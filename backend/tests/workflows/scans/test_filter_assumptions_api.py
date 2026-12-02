"""The read-only view GET /scans/{id}/units/{unit_id}/assumptions over a whole scan.

A Python scan with command-injection-v0.7 (rule G8 and the reason ledger) goes through the real
pipeline with scripted tools, as in test_per_reason_scan.py, on a sample written for this test.
The view states, for each filtered unit, what its filter decision rests on; it stores nothing, so
every existing response of the scan is the same before and after it is read.
"""

import hashlib
import shutil
import uuid
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.scanners import bandit
from app.scanners.pipeline import PipelineResult
from app.scanners.provenance import pinned_file
from app.scanners.semgrep import stage_rule
from app.triage.sinks_python import locate_python_sinks
from app.workflows.scans import task as scan_module
from app.workflows.scans.schemas import UnitDetail
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_legacy_golden import fixed_archive

# Line 5: a task runner. Line 6: an absolute program. Line 7: a program found through PATH.
# Line 8: an element that is a parameter (kept). Line 9: a shell string of one builtin (G2).
SOURCE = (
    "import os\n"
    "import subprocess\n"
    "\n"
    "def build(tag):\n"
    '    subprocess.run(["npm", "run", "build"], check=True)\n'
    '    subprocess.run(["/usr/bin/uname", "-a"])\n'
    '    subprocess.run(["git", "status"])\n'
    '    subprocess.run(["git", "tag", tag])\n'
    '    os.system("echo done")\n'
)
SINKS = {sink["span"]["startLine"]: sink for sink in locate_python_sinks("app.py", SOURCE)}


def _finding(raw_id: str, rule_id: str, region: Any, snapshot: str) -> Any:
    return {
        "raw_id": raw_id,
        "tool": raw_id.split(":")[0],
        "snapshot_sha256": snapshot,
        "rule_id": rule_id,
        "reported_path": "app.py",
        "reported_region": dict(region),
        "reported_cwes": ["CWE-78"],
        "message": "command execution",
        "sink_identity": None,
        "mapping_status": "unresolved",
        "technical_verdict": "unresolved",
        "scope_verdict": "unresolved",
        "raw_result": {"properties": {"issue_severity": "LOW", "issue_confidence": "HIGH"}},
    }


def _run(**kwargs: Any) -> PipelineResult:
    output: Path = kwargs["output"]
    snapshot: str = kwargs["snapshot_sha256"]
    root: Path = kwargs["repository_root"]
    for index, rule in enumerate(kwargs["semgrep_rules"]):
        stage_rule(rule, output / f"rule-{index}.yaml", repository_root=root)
    shutil.copyfile(pinned_file(kwargs["bandit"]["config"], root), output / bandit.STAGED_CONFIG)
    step = {"status": "completed", "exit_code": 0, "argv": ["tool"]}
    steps = {"semgrep": dict(step), "codeql": dict(step), "bandit": dict(step)}
    findings = []
    for line, sink in SINKS.items():
        shell = sink["sink_kind"] == "os.system"
        findings.append(
            _finding(f"bandit:0:{line}a", "B605" if shell else "B603", sink["span"], snapshot)
        )
        if line != 6:
            findings.append(_finding(f"bandit:0:{line}b", "B607", sink["span"], snapshot))
    evidence = []
    if kwargs.get("semgrep_evidence") is not None:
        steps["semgrep-evidence"] = dict(step)
        for line, sink in SINKS.items():
            for index, item in enumerate(sink["args"][0].get("sequence_items", [])):
                evidence.append(
                    _finding(
                        f"semgrep-evidence:{line}e{index}", "x.st-argv-element", item, snapshot
                    )
                )
                if not (line == 8 and index == 2):
                    evidence.append(
                        _finding(
                            f"semgrep-evidence:{line}c{index}",
                            "x.st-argv-constant-element",
                            item,
                            snapshot,
                        )
                    )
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


def _scan(engine: Engine) -> uuid.UUID:
    storage = FakeStorage()
    archive = fixed_archive({"app.py": SOURCE})
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name="Filter assumptions")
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
        scan = Scan(snapshot_id=snapshot.id, config={"profile": "command-injection-v0.7"})
        session.add(scan)
        session.commit()
        scan_id: uuid.UUID = scan.id
    status = scan_module.execute_scan(
        scan_id,
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=_run,
    )
    assert status == "completed"
    return scan_id


def _units(client: TestClient, scan_id: uuid.UUID) -> dict[int, dict[str, Any]]:
    page = client.get(f"/api/v1/scans/{scan_id}/units", params={"limit": 100}).json()
    return {item["start_line"]: item for item in page["items"]}


def test_each_filtered_unit_states_what_its_filter_rests_on(engine: Engine, client: TestClient):
    scan_id = _scan(engine)
    units = _units(client, scan_id)
    assert {line: u["disposition"] for line, u in units.items()} == {
        5: "filtered",
        6: "filtered",
        7: "filtered",
        8: "review",
        9: "filtered",
    }
    views = {
        line: client.get(f"/api/v1/scans/{scan_id}/units/{unit['id']}/assumptions").json()
        for line, unit in units.items()
    }
    assert {line: view["state"] for line, view in views.items()} == {
        5: "not_enough_evidence",
        6: "safe_on_evidence",
        7: "conditional",
        8: None,
        9: "safe_on_evidence",
    }
    assert [gap["id"] for gap in views[5]["gaps"]] == ["indirect_configured_task"]
    assert [a["id"] for a in views[7]["assumptions"]] == ["program_search_path"]
    assert views[7]["weakness_scope"][0]["cwe"] == "CWE-78"
    assert views[8]["applies"] is False and views[8]["kept_because"]
    strict = client.get(
        f"/api/v1/scans/{scan_id}/units/{units[9]['id']}/assumptions", params={"reading": "strict"}
    ).json()
    assert strict["state"] == "conditional"


def test_reading_the_view_changes_no_other_response(engine: Engine, client: TestClient):
    scan_id = _scan(engine)
    units = _units(client, scan_id)
    paths = [
        f"/api/v1/scans/{scan_id}",
        f"/api/v1/scans/{scan_id}/units",
        f"/api/v1/scans/{scan_id}/report",
        f"/api/v1/scans/{scan_id}/report.sarif",
        *(f"/api/v1/scans/{scan_id}/units/{u['id']}" for u in units.values()),
    ]
    before = {path: client.get(path).content for path in paths}
    for unit in units.values():
        client.get(f"/api/v1/scans/{scan_id}/units/{unit['id']}/assumptions")
    assert {path: client.get(path).content for path in paths} == before
    # The unit detail has exactly the fields it had: the view adds none to it.
    detail = client.get(f"/api/v1/scans/{scan_id}/units/{units[5]['id']}").json()
    assert set(detail) == set(UnitDetail.model_fields)


def test_unknown_unit_or_scan_is_not_found(engine: Engine, client: TestClient):
    scan_id = _scan(engine)
    assert (
        client.get(f"/api/v1/scans/{scan_id}/units/{uuid.uuid4()}/assumptions").status_code == 404
    )
    assert (
        client.get(f"/api/v1/scans/{uuid.uuid4()}/units/{uuid.uuid4()}/assumptions").status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/scans/{scan_id}/units/{uuid.uuid4()}/assumptions",
            params={"reading": "other"},
        ).status_code
        == 422
    )
