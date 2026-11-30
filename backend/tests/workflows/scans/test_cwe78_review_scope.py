"""The review scope of the CWE-78 Python member: command-injection-v0.9 and v0.10, alone and in
multi-cwe-v0.21 and multi-cwe-v0.22.

v0.9 is command-injection-v0.7 and v0.10 is command-injection-v0.8, each with one more key in its
Python config, `review_scope: review-scope-v1`. After adjudication, a unit that is still under
review and lies in test code is `out_of_scope`; a unit an evidence rule filtered keeps its record.

The scans below hold the four calls of test_constant_origin_scan twice: in build.py and in
tests/test_build.py. Every tool reports the same alerts in both files, so each unit has a twin in
test code. The scanners and Joern are scripted at their process boundary; the locator, the merge,
adjudication, the scope step, persistence and the API are the real code.

- Units, keys, alerts, priorities and adjudication records are those of the profile without the
  scope; only the disposition, decision and reason of the twins still under review change.
- A twin an evidence rule filtered (G8, G9) stays filtered, with the same record.
- The scan read, the report and /report.sarif count and mark the units apart.
- In a composite profile only the CWE-78 family changes.
"""

import hashlib
import shutil
import uuid
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.scanners import bandit
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import CompositeProfile, ScanProfile, load_any_profile
from app.scanners.provenance import pinned_file
from app.scanners.semgrep import stage_rule
from app.triage import adjudicate as adj
from app.triage.sinks_python import locate_python_sinks
from app.workflows.scans import task as scan_task
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_constant_origin_scan import (
    ARGV,
    HOSTNAME,
    PARAMETER,
    SCRIPT,
    SOURCE,
    joern,
)
from tests.workflows.scans.test_families import STEP
from tests.workflows.scans.test_legacy_golden import fixed_archive
from tests.workflows.scans.test_per_reason_scan import _finding
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

CODE, TEST = "build.py", "tests/test_build.py"
FILES = {CODE: SOURCE, TEST: SOURCE}
SINKS = {
    path: {sink["span"]["startLine"]: sink for sink in locate_python_sinks(path, source)}
    for path, source in FILES.items()
}
FAMILY = "command-injection"
OUTSIDE = "out_of_scope"
SCOPE_DECISION = "S1_OUTSIDE_REVIEW_SCOPE"
# Profile with the scope -> the profile it extends.
SINGLE = {"command-injection-v0.9": "command-injection-v0.7"}
SINGLE_DEEP = {"command-injection-v0.10": "command-injection-v0.8"}
COMPOSITE = {"multi-cwe-v0.21": "multi-cwe-v0.19", "multi-cwe-v0.22": "multi-cwe-v0.20"}
MEMBER_OF = {
    "multi-cwe-v0.21": "command-injection-v0.9",
    "multi-cwe-v0.22": "command-injection-v0.10",
}


def _pipeline() -> Any:
    """Bandit's pattern alerts on every call of both files; Semgrep's argv evidence for line 9."""

    def run(**kwargs: Any) -> PipelineResult:
        output: Path = kwargs["output"]
        snapshot: str = kwargs["snapshot_sha256"]
        root: Path = kwargs["repository_root"]
        for index, rule in enumerate(kwargs["semgrep_rules"]):
            stage_rule(rule, output / f"rule-{index}.yaml", repository_root=root)
        shutil.copyfile(
            pinned_file(kwargs["bandit"]["config"], root), output / bandit.STAGED_CONFIG
        )
        step = {"status": "completed", "exit_code": 0, "argv": ["tool"]}
        steps = {"semgrep": dict(step), "codeql": dict(step), "bandit": dict(step)}
        findings: list[Any] = []
        evidence: list[Any] = []
        for number, path in enumerate(FILES):

            def found(
                name: str,
                rule: str,
                line: int,
                severity: str = "LOW",
                number: int = number,
                path: str = path,
            ) -> Any:
                finding = _finding(
                    f"bandit:{number}:{name}", rule, SINKS[path][line]["span"], snapshot, severity
                )
                return {**finding, "reported_path": path}

            findings += [
                found("5a", "B603", HOSTNAME),
                found("5b", "B607", HOSTNAME),
                found("7a", "B605", SCRIPT, "HIGH"),
                found("8a", "B605", PARAMETER, "HIGH"),
                found("9a", "B603", ARGV),
                found("9b", "B607", ARGV),
            ]
            if kwargs.get("semgrep_evidence") is not None:
                for index, item in enumerate(SINKS[path][ARGV]["args"][0]["sequence_items"]):
                    for rule in ("x.st-argv-element", "x.st-argv-constant-element"):
                        raw_id = f"semgrep-evidence:{rule}:{number}:{index}"
                        evidence.append(
                            {**_finding(raw_id, rule, item, snapshot), "reported_path": path}
                        )
        if kwargs.get("semgrep_evidence") is not None:
            steps["semgrep-evidence"] = dict(step)
        if kwargs.get("codeql_evidence") is not None:
            steps["codeql-evidence"] = dict(step)
        return PipelineResult(
            status="completed",
            steps=steps,  # type: ignore[arg-type]
            findings=findings,
            codeql_query_files=kwargs["codeql_query_sha256"],
            codeql_pack_manifest="name: codeql/queries\n",
            evidence_findings=evidence,
        )

    return run


def _empty_pass(**kwargs: Any) -> tuple[Any, list[Any], bool]:
    """Another member's CodeQL pass on the shared database that reports nothing."""
    (kwargs["output"] / f"{kwargs['name']}.sarif").write_text('{"runs": []}\n', encoding="utf-8")
    return {**STEP, "raw_findings": 0}, [], True


def _empty_member_pass(tool: str, **kwargs: Any) -> tuple[Any, list[Any], bool]:
    return _empty_pass(**kwargs)


def _scan(engine: Engine, profile: str, invoke_fn: Any = None) -> str:
    storage = FakeStorage()
    archive = fixed_archive(FILES)
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name="CWE-78 review scope")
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
        scan_id: uuid.UUID = scan.id
    status = scan_task.execute_scan(
        scan_id,
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=_pipeline(),
        invoke_fn=invoke_fn or joern(available=False),
        analyze_fn=_empty_pass,
        pass_fn=_empty_member_pass,
    )
    assert status == "completed"
    return str(scan_id)


def _units(client: TestClient, scan_id: str, **query: str) -> list[dict[str, Any]]:
    response = client.get(f"/api/v1/scans/{scan_id}/units", params={"size": 100, **query})
    assert response.status_code == 200
    return list(response.json()["items"])


def _by_place(units: list[dict[str, Any]]) -> dict[tuple[str, int], dict[str, Any]]:
    table = {(unit["path"], unit["start_line"]): unit for unit in units}
    assert len(table) == len(units)
    return table


def _other_families(scan: dict[str, Any]) -> list[tuple[Any, ...]]:
    return sorted(
        (f["family"], f["profile_id"], f["units"], f["review"], f["filtered"], f["out_of_scope"])
        for f in scan["families"]
        if f["family"] != FAMILY
    )


def _load(profile_id: str) -> Any:
    settings = get_settings()
    return load_any_profile(settings.triage_root, settings.scan_profiles[profile_id])


@pytest.mark.parametrize(("new", "old"), [*SINGLE.items(), *SINGLE_DEEP.items()])
def test_the_scoped_member_is_its_base_plus_one_key(new: str, old: str):
    mine, theirs = _load(new), _load(old)
    assert isinstance(mine, ScanProfile) and isinstance(theirs, ScanProfile)
    config, before = dict(mine.configs["python"]), dict(theirs.configs["python"])
    assert config.pop("review_scope") == "review-scope-v1"
    del config["config_id"], before["config_id"]
    assert config == before
    assert mine.configs["javascript"] == theirs.configs["javascript"]
    assert (mine.policy, mine.rule_claims) == (theirs.policy, theirs.rule_claims)
    assert scan_task.worst_case_seconds(mine) == scan_task.worst_case_seconds(theirs)


@pytest.mark.parametrize(("new", "old"), COMPOSITE.items())
def test_the_scoped_composite_differs_only_by_its_cwe_78_member(new: str, old: str):
    mine, theirs = _load(new), _load(old)
    assert isinstance(mine, CompositeProfile) and isinstance(theirs, CompositeProfile)
    assert mine.composition == theirs.composition
    for (family, member), (old_family, old_member) in zip(
        mine.members, theirs.members, strict=True
    ):
        assert family == old_family
        if family == FAMILY:
            assert member.profile_id == MEMBER_OF[new]
        else:
            assert (member.profile_id, member.manifest_sha256) == (
                old_member.profile_id,
                old_member.manifest_sha256,
            )
    assert scan_task.worst_case_seconds(mine) == scan_task.worst_case_seconds(theirs)


def test_a_unit_under_review_in_test_code_leaves_the_list_and_a_filtered_one_stays(
    client: TestClient, engine: Engine
):
    (new, old), *_ = SINGLE.items()
    scoped, unscoped = _scan(engine, new), _scan(engine, old)
    before, after = _by_place(_units(client, unscoped)), _by_place(_units(client, scoped))
    assert set(before) == set(after) == {(p, n) for p in FILES for n in SINKS[p]}
    # Without the scope the two files decide alike: three calls kept, the constant list filtered.
    for path in FILES:
        assert {n: before[path, n]["disposition"] for n in SINKS[path]} == {
            HOSTNAME: "review",
            SCRIPT: "review",
            PARAMETER: "review",
            ARGV: "filtered",
        }
    for place, unit in after.items():
        old_unit = before[place]
        assert (unit["unit_key"], unit["priority"], unit["tools"], unit["candidate_key"]) == (
            old_unit["unit_key"],
            old_unit["priority"],
            old_unit["tools"],
            old_unit["candidate_key"],
        )
        moved = place[0] == TEST and place[1] != ARGV
        assert unit["disposition"] == (OUTSIDE if moved else old_unit["disposition"])
        assert unit["filter_rule"] == old_unit["filter_rule"]
    assert after[TEST, ARGV]["filter_rule"] == adj.CONSTANT_ARGV
    # The review list and the filtered list hold no unit out of scope.
    assert {(u["path"], u["start_line"]) for u in _units(client, scoped, disposition="review")} == {
        (CODE, HOSTNAME),
        (CODE, SCRIPT),
        (CODE, PARAMETER),
    }
    assert {
        (u["path"], u["start_line"]) for u in _units(client, scoped, disposition="filtered")
    } == {(CODE, ARGV), (TEST, ARGV)}
    assert len(_units(client, scoped, disposition=OUTSIDE)) == 3


def test_a_unit_out_of_scope_keeps_its_ledger_and_says_why(client: TestClient, engine: Engine):
    (new, old), *_ = SINGLE.items()
    scoped, unscoped = _scan(engine, new), _scan(engine, old)
    for line in (HOSTNAME, SCRIPT, PARAMETER):
        place = (TEST, line)
        now = _by_place(_units(client, scoped))[place]
        then = _by_place(_units(client, unscoped))[place]
        detail = client.get(f"/api/v1/scans/{scoped}/units/{now['id']}").json()
        old_detail = client.get(f"/api/v1/scans/{unscoped}/units/{then['id']}").json()
        assert detail["decision_id"] == SCOPE_DECISION
        assert "review-scope-v1" in detail["reason"] and TEST in detail["reason"]
        # What the evidence showed is unchanged: the same ledger, entry for entry.
        assert detail["adjudication"]["reasons"] == old_detail["adjudication"]["reasons"]
        assert detail["adjudication"]["version"] == old_detail["adjudication"]["version"]
        assert {reason["status"] for reason in detail["adjudication"]["reasons"]} == {"open"}
    # The filtered twin is the unit of the profile without a scope, record for record.
    now = _by_place(_units(client, scoped))[TEST, ARGV]
    then = _by_place(_units(client, unscoped))[TEST, ARGV]
    detail = client.get(f"/api/v1/scans/{scoped}/units/{now['id']}").json()
    old_detail = client.get(f"/api/v1/scans/{unscoped}/units/{then['id']}").json()
    for key in ("decision_id", "reason", "disposition", "adjudication", "kept_because"):
        assert detail[key] == old_detail[key], key


def test_the_scan_read_the_report_and_the_export_count_them_apart(
    client: TestClient, engine: Engine
):
    (new, _old), *_ = SINGLE.items()
    scan_id = _scan(engine, new)
    read = client.get(f"/api/v1/scans/{scan_id}").json()
    assert read["disposition_counts"] == {"review": 3, "filtered": 2, OUTSIDE: 3, "reference": 0}
    report = client.get(f"/api/v1/scans/{scan_id}/report").json()
    family = next(f for f in report["families"] if f["family"] == FAMILY)
    assert (family["main_list"], family["filtered"], family["out_of_scope"]) == (3, 2, 3)
    assert report["stages"]["out_of_scope"] == 3
    (listed,) = family["out_of_scope_files"]
    assert (listed["path"], listed["scope"], listed["candidates"], listed["tools"]) == (
        TEST,
        "review-scope-v1",
        3,
        ["bandit"],
    )
    outside = {u["unit_key"] for u in _units(client, scan_id, disposition=OUTSIDE)}
    filtered = {u["unit_key"] for u in _units(client, scan_id, disposition="filtered")}
    sarif = client.get(f"/api/v1/scans/{scan_id}/report.sarif").json()
    results = [result for run in sarif["runs"] for result in run["results"]]
    marked = [r for r in results if r["properties"]["securityTriage"].get("unitKey") in outside]
    assert len(marked) == 4  # B603 and B607 at line 5, B605 at lines 7 and 8
    for result in marked:
        triage = result["properties"]["securityTriage"]
        assert triage["disposition"] == OUTSIDE
        assert triage["reviewScope"]["scope"] == "review-scope-v1"
        assert result["suppressions"][0]["justification"].startswith("Ngoài phạm vi rà")
        # The alert's own reason is still exported with its status.
        assert triage["reason"]["status"] == "open"
    by_evidence = [
        r for r in results if r["properties"]["securityTriage"].get("unitKey") in filtered
    ]
    assert len(by_evidence) == 4
    for result in by_evidence:
        triage = result["properties"]["securityTriage"]
        assert triage["disposition"] == "filtered" and "reviewScope" not in triage
        assert triage["reason"]["refutedBy"] == adj.CONSTANT_ARGV


def test_a_unit_rule_g9_filtered_in_test_code_stays_filtered(client: TestClient, engine: Engine):
    (new, old), *_ = SINGLE_DEEP.items()
    scoped = _scan(engine, new, joern(HOSTNAME, SCRIPT))
    unscoped = _scan(engine, old, joern(HOSTNAME, SCRIPT))
    before, after = _by_place(_units(client, unscoped)), _by_place(_units(client, scoped))
    for path in FILES:
        assert {n: before[path, n]["filter_rule"] for n in SINKS[path]} == {
            HOSTNAME: adj.CONSTANT_ORIGIN,
            SCRIPT: adj.CONSTANT_ORIGIN,
            PARAMETER: None,
            ARGV: adj.CONSTANT_ARGV,
        }
    # Only the call that takes a parameter is still under review, so only its twin moves.
    assert {place: (u["disposition"], u["filter_rule"]) for place, u in after.items()} == {
        **{place: (u["disposition"], u["filter_rule"]) for place, u in before.items()},
        (TEST, PARAMETER): (OUTSIDE, None),
    }
    # Without Joern nothing is filtered by G9, and the scope still applies.
    alone = _by_place(_units(client, _scan(engine, new)))
    assert {line: alone[TEST, line]["disposition"] for line in SINKS[TEST]} == {
        HOSTNAME: OUTSIDE,
        SCRIPT: OUTSIDE,
        PARAMETER: OUTSIDE,
        ARGV: "filtered",
    }


@pytest.mark.parametrize(("new", "old"), COMPOSITE.items())
def test_in_a_composite_only_the_cwe_78_family_changes(
    client: TestClient, engine: Engine, new: str, old: str
):
    scoped = _scan(engine, new, joern(HOSTNAME, SCRIPT))
    unscoped = _scan(engine, old, joern(HOSTNAME, SCRIPT))
    before, after = _by_place(_units(client, unscoped)), _by_place(_units(client, scoped))
    assert set(before) == set(after)
    moved = {
        place for place in after if after[place]["disposition"] != before[place]["disposition"]
    }
    assert moved and {path for path, _ in moved} == {TEST}
    for place in moved:
        assert (before[place]["disposition"], after[place]["disposition"]) == ("review", OUTSIDE)
        assert after[place]["analysis_family"] == FAMILY
    for place in set(after) - moved:
        assert (after[place]["unit_key"], after[place]["filter_rule"]) == (
            before[place]["unit_key"],
            before[place]["filter_rule"],
        )
    read, old_read = (client.get(f"/api/v1/scans/{s}").json() for s in (scoped, unscoped))
    mine = next(f for f in read["families"] if f["family"] == FAMILY)
    theirs = next(f for f in old_read["families"] if f["family"] == FAMILY)
    assert mine["out_of_scope"] == len(moved) and theirs["out_of_scope"] == 0
    assert mine["filtered"] == theirs["filtered"]
    assert mine["review"] == theirs["review"] - len(moved)
    assert _other_families(read) == _other_families(old_read)
    first = _units(client, scoped, disposition=OUTSIDE)[0]
    detail = client.get(f"/api/v1/scans/{scoped}/units/{first['id']}").json()
    assert detail["decision_id"] == SCOPE_DECISION and "review-scope-v1" in detail["reason"]
