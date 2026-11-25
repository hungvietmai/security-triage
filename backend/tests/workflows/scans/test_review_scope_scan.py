"""The declared review scope of the CWE-89 member: multi-cwe-v0.15 and multi-cwe-v0.16.

Both are multi-cwe-v0.12 and multi-cwe-v0.13 whose sql-injection member (sql-injection-v0.6, v0.7)
declares `review_scope: review-scope-v1`: after the merge, a Python unit in test code is
`out_of_scope`. The scan holds db.py of test_sql_multitool and a copy of it in tests/test_db.py, and
every tool reports the same alerts in both files, so each in-scope unit has a twin outside the
scope.

- Units, alerts and unit keys of every family are those of multi-cwe-v0.13 / v0.12; only the
  disposition of the units in tests/ changes, and only for sql-injection.
- The review list leaves them out; `disposition=out_of_scope` lists them.
- The report counts them per family, language and stage, and lists the file with its tools.
- /report.sarif keeps their results, marked `out_of_scope`, with the scope and a suppression saying
  why.
- The comparison of the deep and the standard mode counts a new unit outside the scope apart from
  the items to review.
"""

import copy
import dataclasses
import hashlib
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.workflows.scans import task as scan_task
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_composite_scan import _never_invoked
from tests.workflows.scans.test_legacy_golden import fixed_archive
from tests.workflows.scans.test_scan_modes import (
    LINE3,
    LITERAL5,
    ModeTools,
    _load,
    _member,
    _sql,
    no_object_store,  # noqa: F401
)
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401
from tests.workflows.scans.test_sql_multitool import DB_SOURCE, FILES, LINE4, LINE7

TEST_FILE = "tests/test_db.py"
SCOPED_FILES = {**FILES, TEST_FILE: DB_SOURCE}
STANDARD, DEEP = "multi-cwe-v0.15", "multi-cwe-v0.16"
OLD_STANDARD, OLD_DEEP = "multi-cwe-v0.12", "multi-cwe-v0.13"


def _twins(found: list[Any], name: str) -> list[Any]:
    """The same alerts, reported in tests/test_db.py, with raw IDs after the originals."""
    twins = []
    for offset, finding in enumerate(found):
        twin = copy.deepcopy(finding)
        twin["raw_id"] = f"{name}:0:{len(found) + offset}"
        twin["reported_path"] = TEST_FILE
        twins.append(twin)
    return twins


@dataclasses.dataclass
class ScopeTools(ModeTools):
    """ModeTools, every SQL alert of db.py also reported in tests/test_db.py."""

    def _sql_alerts(self, name: str) -> list[Any]:
        found = super()._sql_alerts(name)
        return found + _twins(found, name)

    def member_pass(self, tool: str, **kwargs: Any) -> tuple[Any, list[Any], bool]:
        record, found, complete = super().member_pass(tool, **kwargs)
        found = found + _twins(found, kwargs["name"])
        return {**record, "raw_findings": len(found)}, found, complete


def _tools() -> ScopeTools:
    return ScopeTools(bandit_regions=(LINE4, LITERAL5, LINE7, LINE3))


def _scan(engine: Engine, profile: str) -> str:
    storage = FakeStorage()
    archive = fixed_archive(SCOPED_FILES)
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name="Scope")
        session.add(project)
        session.flush()
        snapshot = SourceSnapshot(
            project_id=project.id,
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
    tools = _tools()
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


def _units(client: TestClient, scan_id: str, **query: str) -> list[dict[str, Any]]:
    response = client.get(f"/api/v1/scans/{scan_id}/units", params={"size": 100, **query})
    assert response.status_code == 200
    return list(response.json()["items"])


def _same_scan_moving_twins(client: TestClient, old: str, new: str) -> None:
    """Every unit of `new` is a unit of `old` with the same key and alerts; only the dispositions of
    the sql-injection units in tests/ differ."""
    before = {u["unit_key"]: u for u in _units(client, old)}
    after = {u["unit_key"]: u for u in _units(client, new)}
    assert set(before) == set(after)
    for key, unit in after.items():
        old_unit = before[key]
        assert (unit["path"], unit["tools"], unit["analysis_family"]) == (
            old_unit["path"],
            old_unit["tools"],
            old_unit["analysis_family"],
        )
        moved = unit["analysis_family"] == "sql-injection" and unit["path"] == TEST_FILE
        if moved:
            assert (old_unit["disposition"], unit["disposition"]) == ("review", "out_of_scope")
        else:
            assert unit["disposition"] == old_unit["disposition"]


def test_the_scope_profiles_differ_from_the_modes_only_by_the_cwe89_member_config():
    for new, old in ((STANDARD, OLD_STANDARD), (DEEP, OLD_DEEP)):
        mine, theirs = _load(new), _load(old)
        assert [(f, m.profile_id) for f, m in mine.members if f != "sql-injection"] == [
            (f, m.profile_id) for f, m in theirs.members if f != "sql-injection"
        ]
        member, before = _member(mine, "sql-injection"), _member(theirs, "sql-injection")
        config, old_config = dict(member.configs["python"]), dict(before.configs["python"])
        assert config.pop("semgrep_target_selection") == "worker-controlled-v1"
        assert config.pop("review_scope") == "review-scope-v1"
        for key in ("config_id", "purpose"):
            del config[key], old_config[key]
        assert config == old_config
        assert member.configs["javascript"] == before.configs["javascript"]
        assert (member.rules, member.unit_merge) == (before.rules, before.unit_merge)


@pytest.mark.usefixtures("no_object_store")
def test_units_in_test_code_leave_the_review_list_and_nothing_else_changes(
    client: TestClient, engine
):
    for new, old in ((DEEP, OLD_DEEP), (STANDARD, OLD_STANDARD)):
        scoped, unscoped = _scan(engine, new), _scan(engine, old)
        assert client.get(f"/api/v1/scans/{scoped}").json()["status"] == "completed"
        _same_scan_moving_twins(client, unscoped, scoped)
        review = _units(client, scoped, disposition="review")
        outside = _units(client, scoped, disposition="out_of_scope")
        assert outside and {u["path"] for u in outside} == {TEST_FILE}
        sql_paths = {u["path"] for u in review if u["analysis_family"] == "sql-injection"}
        assert TEST_FILE not in sql_paths
        # Each out-of-scope unit has an in-scope twin in db.py.
        assert sorted(u["start_line"] for u in outside) == sorted(
            u["start_line"]
            for u in review
            if u["analysis_family"] == "sql-injection" and u["path"] == "db.py"
        )
        detail = client.get(f"/api/v1/scans/{scoped}/units/{outside[0]['id']}").json()
        assert detail["decision_id"] == "S1_OUTSIDE_REVIEW_SCOPE"
        assert "review-scope-v1" in detail["reason"] and TEST_FILE in detail["reason"]
        read = client.get(f"/api/v1/scans/{scoped}").json()
        sql = next(f for f in read["families"] if f["family"] == "sql-injection")
        assert sql["out_of_scope"] == len(outside)
        assert read["disposition_counts"]["out_of_scope"] == len(outside)
        python = next(run for run in sql["runs"] if run["language"] == "python")
        assert python["out_of_scope"] == len(outside)
        assert python["review"] == len(outside)


def test_the_report_lists_the_files_outside_the_review_list(client: TestClient, engine):
    scan_id = _scan(engine, DEEP)
    report = client.get(f"/api/v1/scans/{scan_id}/report").json()
    sql = next(f for f in report["families"] if f["family"] == "sql-injection")
    outside = [c for c in report["candidates"] if c["disposition"] == "out_of_scope"]
    assert sql["out_of_scope"] == len(outside) == 5
    assert sql["main_list"] == 5 and sql["filtered"] == 0
    assert report["stages"]["out_of_scope"] == 5
    assert sql["out_of_scope_files"] == [
        {
            "path": TEST_FILE,
            "language": "python",
            "scope": "review-scope-v1",
            "reason": "mã kiểm thử",
            "candidates": 5,
            "raw_alerts": sum(c["raw_alerts"] for c in outside),
            "tools": ["bandit", "codeql", "semgrep"],
        }
    ]
    python = next(row for row in sql["languages"] if row["language"] == "python")
    assert (python["main_list"], python["out_of_scope"]) == (5, 5)
    semgrep = next(s for s in python["steps"] if s["name"] == "semgrep-sql-injection")
    assert semgrep["status"] == "completed"
    # Out of scope candidates come after the review list.
    dispositions = [c["disposition"] for c in report["candidates"]]
    assert dispositions == sorted(
        dispositions, key={"review": 0, "filtered": 1, "out_of_scope": 2}.__getitem__
    )


def test_out_of_scope_results_stay_in_the_sarif_export_marked_with_the_scope(
    client: TestClient, engine
):
    scan_id = _scan(engine, DEEP)
    outside = {u["unit_key"] for u in _units(client, scan_id, disposition="out_of_scope")}
    sarif = client.get(f"/api/v1/scans/{scan_id}/report.sarif").json()
    marked = [
        result
        for run in sarif["runs"]
        for result in run["results"]
        if result["properties"]["securityTriage"].get("unitKey") in outside
    ]
    assert marked and len({r["properties"]["securityTriage"]["unitKey"] for r in marked}) == 5
    for result in marked:
        triage = result["properties"]["securityTriage"]
        assert triage["disposition"] == "out_of_scope"
        assert triage["reviewScope"]["scope"] == "review-scope-v1"
        assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == TEST_FILE
        assert result["suppressions"][0]["justification"].startswith("Ngoài phạm vi rà")
    others = [
        result
        for run in sarif["runs"]
        for result in run["results"]
        if result["properties"]["securityTriage"].get("unitKey") not in outside
    ]
    assert others and all("reviewScope" not in r["properties"]["securityTriage"] for r in others)


@pytest.mark.usefixtures("no_object_store")
def test_the_deep_mode_counts_new_units_outside_the_scope_apart(client: TestClient, engine):
    standard, deep = _scan(engine, STANDARD), _scan(engine, DEEP)
    sql = _sql(client.get(f"/api/v1/scans/{deep}/compare/{standard}").json())
    # The Bandit-only item on line 3, once in db.py (to review) and once in tests/ (out of scope).
    assert sorted((u["path"], u["start_line"], u["disposition"]) for u in sql["new"]) == [
        ("db.py", 3, "review"),
        (TEST_FILE, 3, "out_of_scope"),
    ]
    assert (sql["extra_review_items"], sql["new_out_of_scope"]) == (1, 1)
    assert sql["invariant_holds"] is True
    assert {u["disposition"] for u in sql["merged"] if u["path"] == TEST_FILE} == {"out_of_scope"}
