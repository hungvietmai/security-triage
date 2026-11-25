"""The two CWE-89 Python scan modes and the comparison of two scans of one snapshot.

- Standard mode, multi-cwe-v0.12: multi-cwe-v0.9 with sql-injection-v0.4 (CodeQL and Semgrep, no
  Bandit) as the CWE-89 member; every other member is v0.9's, byte for byte.
- Deep-review mode, multi-cwe-v0.9: sql-injection-v0.3, which also runs Bandit and joins a B608
  alert to the call that runs its SQL string.
- GET /scans/{id}/compare/{baseline}: what the deep scan adds, per family and language: units
  unchanged, units that took Bandit alerts into an item the standard scan already had (merged),
  units only the deep scan has (new: the extra items to review), and the missing data of a step that
  did not complete. Every listed alert points at its result in /report.sarif.

Same scripted tools and synthetic db.py as test_sql_linked_merge, with one more B608 alert on
line 3, where no other tool reports: it is the one item the deep mode adds.
"""

import dataclasses
import hashlib
import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.scanners.profile import CompositeProfile, DetectionProfile, load_any_profile
from app.workflows.scans import compare
from app.workflows.scans import task as scan_task
from app.workflows.scans.families import FAMILY_OF_PROFILE
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_composite_scan import _never_invoked
from tests.workflows.scans.test_families import STEP
from tests.workflows.scans.test_legacy_golden import fixed_archive
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401
from tests.workflows.scans.test_sql_multitool import (
    BANDIT_PASS,
    FILES,
    LINE4,
    LINE7,
    MultiTools,
    _db_region,
)

STANDARD, DEEP = "multi-cwe-v0.12", "multi-cwe-v0.9"
SQL_STANDARD, SQL_DEEP = "sql-injection-v0.4", "sql-injection-v0.3"
SSRF_PASS = "codeql-ssrf"
LITERAL5 = _db_region(5, "'SELECT * FROM t WHERE b = '")
# No other tool reports here, and no SQL call holds it: a unit of its own in the deep mode.
LINE3 = _db_region(3, "'db'")


@dataclasses.dataclass
class ModeTools(MultiTools):
    """The tools of test_sql_linked_merge, plus an empty CWE-918 pass (multi-cwe-v0.9 has it)."""

    ssrf_pass: str = "completed"

    def analyze(self, **kwargs: Any) -> tuple[Any, list[Any], bool]:
        if kwargs["name"] != SSRF_PASS:
            return super().analyze(**kwargs)
        if self.ssrf_pass == "failed":
            raise RuntimeError("Scanner produced no SARIF output")
        (kwargs["output"] / f"{SSRF_PASS}.sarif").write_text('{"runs": []}\n', encoding="utf-8")
        return {**STEP, "status": "completed", "raw_findings": 0}, [], True


def _tools(**options: Any) -> ModeTools:
    return ModeTools(bandit_regions=(LINE4, LITERAL5, LINE7, LINE3), **options)


def _load(profile_id: str) -> CompositeProfile:
    settings = get_settings()
    profile = load_any_profile(settings.triage_root, settings.scan_profiles[profile_id])
    assert isinstance(profile, CompositeProfile)
    return profile


def _member(profile: CompositeProfile, family: str) -> DetectionProfile:
    found = [member for name, member in profile.members if name == family]
    assert len(found) == 1 and isinstance(found[0], DetectionProfile)
    return found[0]


def _scan(engine: Engine, tools: ModeTools, profile: str, project: uuid.UUID | None = None) -> str:
    """One scan of FILES with `profile`; scans of one project share the same snapshot bytes."""
    storage = FakeStorage()
    archive = fixed_archive(FILES)
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        if project is None:
            row = Project(name="Modes")
            session.add(row)
            session.flush()
            project = row.id
        snapshot = SourceSnapshot(
            project_id=project,
            bucket="sources",
            object_key="snapshots/s.tgz",
            sha256=hashlib.sha256(archive).hexdigest(),
            status="ready",
        )
        session.add(snapshot)
        session.flush()
        scan = Scan(snapshot_id=snapshot.id, config={"profile": profile})
        session.add(scan)
        session.commit()
        scan_id = scan.id
    scan_task.execute_scan(
        scan_id,
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=tools.pipeline,
        invoke_fn=_never_invoked,
        analyze_fn=tools.analyze,
        pass_fn=tools.member_pass,
    )
    return str(scan_id)


def _sql(comparison: dict[str, Any]) -> dict[str, Any]:
    return next(
        f
        for f in comparison["families"]
        if (f["family"], f["language"]) == ("sql-injection", "python")
    )


@pytest.fixture
def no_object_store(monkeypatch):
    """The comparison reads a partial step's stored SARIF; here the store says nothing."""
    monkeypatch.setattr(compare, "object_reader", lambda bucket: lambda key: b'{"runs": []}')


# --- Profiles -------------------------------------------------------------------------------


def test_the_standard_mode_is_v0_9_with_only_the_cwe89_member_replaced():
    ours, deep = _load(STANDARD), _load(DEEP)
    assert ours.composition == deep.composition
    assert [family for family, _ in ours.members] == [family for family, _ in deep.members]
    for (family, mine), (_, theirs) in zip(ours.members, deep.members, strict=True):
        if family == "sql-injection":
            assert (mine.profile_id, theirs.profile_id) == (SQL_STANDARD, SQL_DEEP)
        else:
            assert mine.profile_id == theirs.profile_id
            assert mine.manifest_sha256 == theirs.manifest_sha256
    assert FAMILY_OF_PROFILE[SQL_STANDARD] == FAMILY_OF_PROFILE[SQL_DEEP] == "sql-injection"
    assert scan_task.worst_case_seconds(ours) <= scan_task.worst_case_seconds(deep)


def test_the_standard_cwe89_member_is_the_deep_one_without_bandit():
    ours = _member(_load(STANDARD), "sql-injection")
    deep = _member(_load(DEEP), "sql-injection")
    assert ours.unit_merge == deep.unit_merge == "sql-call-site-v2"
    assert ours.priority == deep.priority
    python, deep_python = ours.configs["python"], deep.configs["python"]
    assert python["scanners"] == ["semgrep", "codeql"]
    assert "bandit" not in python and "bandit" in deep_python["scanners"]
    same = ("semgrep_rules", "codeql_queries", "codeql_query_sha256", "jobs", "timeout_seconds")
    for key in same:
        assert python[key] == deep_python[key]
    assert ours.configs["javascript"] == deep.configs["javascript"]
    assert set(deep.rules["python"]) - set(ours.rules["python"]) == {"B608", "B610", "B611"}
    assert ours.rules["javascript"] == deep.rules["javascript"]


# --- Comparison -----------------------------------------------------------------------------


def test_the_deep_mode_adds_bandit_alerts_to_old_items_and_one_new_item(
    client: TestClient, engine, no_object_store
):
    standard = _scan(engine, _tools(), STANDARD)
    deep = _scan(engine, _tools(), DEEP)
    for scan_id in (standard, deep):
        assert client.get(f"/api/v1/scans/{scan_id}").json()["status"] == "completed"
    response = client.get(f"/api/v1/scans/{deep}/compare/{standard}")
    assert response.status_code == 200
    comparison = response.json()
    assert (comparison["scan_profile"], comparison["baseline_profile"]) == (DEEP, STANDARD)
    sql = _sql(comparison)
    assert (sql["scan_member"], sql["baseline_member"]) == (SQL_DEEP, SQL_STANDARD)
    assert sql["complete"] is True and sql["missing"] == []
    assert {s["name"] for s in sql["scan_steps"]} >= {BANDIT_PASS, "semgrep-sql-injection"}
    assert BANDIT_PASS not in {s["name"] for s in sql["baseline_steps"]}
    # Standard: lines 4, 5, 6, 7. Deep: the same four items, three of them with a Bandit alert
    # (line 6 by the B608 link of the literal on line 5), plus the Bandit-only item on line 3.
    assert (sql["baseline_units"], sql["scan_units"]) == (4, 5)
    assert sql["unchanged"] == 1
    assert sorted(u["start_line"] for u in sql["merged"]) == [4, 6, 7]
    assert [(u["start_line"], u["tools"]) for u in sql["new"]] == [(3, ["bandit"])]
    assert (sql["regrouped"], sql["removed"]) == ([], [])
    assert (sql["new_alerts"], sql["new_alerts_in_merged"], sql["new_alerts_in_new_units"]) == (
        4,
        3,
        1,
    )
    assert sql["extra_review_items"] == 1 and sql["invariant_holds"] is True
    for unit in sql["merged"]:
        assert unit["baseline_unit_key"]
        new = [a for a in unit["alerts"] if not a["in_baseline"]]
        assert [a["tool_pass"] for a in new] == [BANDIT_PASS]
    # Every other family is the same in both modes.
    others = [f for f in comparison["families"] if f["family"] != "sql-injection"]
    assert others and all(
        not f["new"] and not f["merged"] and not f["removed"] and f["unchanged"] == f["scan_units"]
        for f in others
    )


def test_a_merged_item_traces_to_its_original_results_in_the_sarif_export(
    client: TestClient, engine, no_object_store
):
    standard = _scan(engine, _tools(), STANDARD)
    deep = _scan(engine, _tools(), DEEP)
    sql = _sql(client.get(f"/api/v1/scans/{deep}/compare/{standard}").json())
    sarif = client.get(f"/api/v1/scans/{deep}/report.sarif").json()
    for unit in sql["merged"] + sql["new"]:
        by_key = [
            (run_index, result_index)
            for run_index, run in enumerate(sarif["runs"])
            for result_index, result in enumerate(run["results"])
            if result["properties"]["securityTriage"]["unitKey"] == unit["unit_key"]
        ]
        listed = [(a["sarif_run_index"], a["sarif_result_index"]) for a in unit["alerts"]]
        assert sorted(listed) == sorted(by_key)
        for alert in unit["alerts"]:
            run = sarif["runs"][alert["sarif_run_index"]]
            result = run["results"][alert["sarif_result_index"]]
            assert run["tool"]["driver"]["name"] == alert["tool_pass"]
            assert result["ruleId"] == alert["rule_id"]
            region = result["locations"][0]["physicalLocation"]["region"]
            assert region["startLine"] == alert["start_line"]


def test_the_report_says_which_steps_ran_for_each_family(client: TestClient, engine):
    standard = _scan(engine, _tools(), STANDARD)
    deep = _scan(engine, _tools(), DEEP)

    def sql_steps(scan_id: str) -> dict[str, str]:
        report = client.get(f"/api/v1/scans/{scan_id}/report").json()
        family = next(f for f in report["families"] if f["family"] == "sql-injection")
        row = next(r for r in family["languages"] if r["language"] == "python")
        return {s["name"]: s["status"] for s in row["steps"] if s["kind"] == "detection"}

    assert sql_steps(standard) == {
        "codeql-sql-injection": "completed",
        "semgrep-sql-injection": "completed",
    }
    assert sql_steps(deep) == {
        "codeql-sql-injection": "completed",
        "semgrep-sql-injection": "completed",
        BANDIT_PASS: "completed",
    }
    # A member pass that runs detection and its evidence query in one command is listed too.
    report = client.get(f"/api/v1/scans/{standard}/report").json()
    path = next(f for f in report["families"] if f["family"] == "path-traversal")
    row = next(r for r in path["languages"] if r["language"] == "python")
    assert {s["name"]: s["kind"] for s in row["steps"]}["codeql-path-traversal"] == (
        "detection+evidence"
    )


def test_a_partial_bandit_pass_is_reported_as_missing_data(client: TestClient, engine, monkeypatch):
    stored = b'{"runs": [{"invocations": [{"toolExecutionNotifications": [{"level": "error", ' + (
        b'"locations": [{"physicalLocation": {"artifactLocation": {"uri": "./db.py"}}}]}]}]}]}'
    )
    read: list[str] = []

    def reader(bucket: str) -> Any:
        def read_object(key: str) -> bytes:
            read.append(key)
            return stored

        return read_object

    monkeypatch.setattr(compare, "object_reader", reader)
    standard = _scan(engine, _tools(), STANDARD)
    deep = _scan(engine, _tools(bandit_pass="partial"), DEEP)
    sql = _sql(client.get(f"/api/v1/scans/{deep}/compare/{standard}").json())
    assert sql["complete"] is False
    assert [(m["scan"], m["step"], m["status"]) for m in sql["missing"]] == [
        ("scan", BANDIT_PASS, "partial")
    ]
    assert sql["missing"][0]["unanalysed_files"] == ["db.py"]
    assert len(read) == 1 and read[0].endswith(f"{BANDIT_PASS}.sarif")


def test_a_failed_step_of_a_family_without_items_is_still_reported(client: TestClient, engine):
    # CWE-918 has no alert in either scan; its only pass fails in the deep scan. The family must
    # keep its row, marked incomplete, rather than vanish with its (empty) list of items.
    standard = _scan(engine, _tools(), STANDARD)
    deep = _scan(engine, _tools(ssrf_pass="failed"), DEEP)
    comparison = client.get(f"/api/v1/scans/{deep}/compare/{standard}").json()
    ssrf = next(
        f for f in comparison["families"] if (f["family"], f["language"]) == ("ssrf", "python")
    )
    assert (ssrf["baseline_units"], ssrf["scan_units"], ssrf["complete"]) == (0, 0, False)
    assert [(m["scan"], m["step"], m["status"]) for m in ssrf["missing"]] == [
        ("scan", SSRF_PASS, "failed")
    ]
    assert ssrf["missing"][0]["error"] == "Scanner produced no SARIF output"
    # Every family and language the scan's report lists has a row in the comparison, items or not.
    report = client.get(f"/api/v1/scans/{deep}/report").json()
    assessed = {
        (f["family"], row["language"]) for f in report["families"] for row in f["languages"]
    }
    assert {(f["family"], f["language"]) for f in comparison["families"]} == assessed


def test_scans_of_different_snapshots_cannot_be_compared(client: TestClient, engine, monkeypatch):
    standard = _scan(engine, _tools(), STANDARD)
    deep = _scan(engine, _tools(), DEEP)
    with Session(engine) as session:
        scan = session.get_one(Scan, uuid.UUID(deep))
        snapshot = session.get_one(SourceSnapshot, scan.snapshot_id)
        snapshot.sha256 = "0" * 64
        session.commit()
    response = client.get(f"/api/v1/scans/{deep}/compare/{standard}")
    assert response.status_code == 409
    assert "different snapshots" in response.json()["detail"]
    missing = client.get(f"/api/v1/scans/{deep}/compare/{uuid.uuid4()}")
    assert missing.status_code == 404
