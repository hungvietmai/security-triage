"""The stored evidence record (assumption-record-v1) through a real scan task.

A Python CWE-78 scan with command-injection-py-v0.3, on a sample written for this test, runs once
as pinned and once with only `adjudication.assumption_record` added to its Python config. Only
the scanners' outputs are scripted (Bandit's rating, Semgrep's argv elements); the locator,
reconciliation, claims, adjudication, the record step, review scope, review lists and persistence
are real. Every decision is the same; each only gains its record, whose state is the read-time
derivation's. The helpers here are reused by the scan test of command-injection-py-v0.4.
"""

import dataclasses
import json
import shutil
import uuid
from typing import Any

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.scans.models import Scan
from app.features.triage.models import LocationUnit, UnitAssessment
from app.scanners import bandit
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import ScanProfile, load_any_profile
from app.scanners.provenance import pinned_file
from app.scanners.semgrep import stage_rule
from app.triage import evidence_record as er
from app.triage.filter_assumptions import derive
from app.triage.sinks_python_v3 import locate_python_sinks_v3
from app.workflows.scans import task as scan_module
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_composite_scan import _never_invoked, _scan
from tests.workflows.scans.test_cwe78_py_both import PACK
from tests.workflows.scans.test_cwe78_review_scope import _empty_member_pass, _empty_pass
from tests.workflows.scans.test_per_reason_scan import _finding
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

PY_V03 = "command-injection-py-v0.3"
# Line 6: a task runner with cwd at run time. Line 7: an absolute program. Line 8: PATH with cwd
# at run time. Line 9: a builtin string (G2). Line 10: an element that is a parameter (kept).
# Line 11: an interpreter reading its program from stdin. Line 12: a relative script.
SOURCE = """import os
import subprocess
import sys

def run(tag, build_dir):
    subprocess.run(["npm", "run", "build"], cwd=build_dir)
    subprocess.run(["/usr/bin/uname", "-a"])
    subprocess.run(["git", "status"], cwd=build_dir)
    os.system("echo done")
    subprocess.run(["git", "tag", tag])
    subprocess.Popen([sys.executable], stdin=subprocess.PIPE)
    subprocess.run([sys.executable, "tools/gen.py"])
"""
SINKS = {sink["span"]["startLine"]: sink for sink in locate_python_sinks_v3("app.py", SOURCE)}
FILTERED_BY_PY_V03 = {6, 7, 8, 9, 11, 12}


def pipeline(**kwargs: Any) -> PipelineResult:
    """Bandit B603/B605 on every call, B607 on bare program names; Semgrep's argv evidence."""
    root, output = kwargs["repository_root"], kwargs["output"]
    for index, rule in enumerate(kwargs["semgrep_rules"]):
        stage_rule(rule, output / f"rule-{index}.yaml", repository_root=root)
    shutil.copyfile(pinned_file(kwargs["bandit"]["config"], root), output / bandit.STAGED_CONFIG)
    assert kwargs["python_query_pack"] == kwargs["repository_root"] / PACK
    snapshot = kwargs["snapshot_sha256"]
    findings, evidence = [], []
    for line, sink in SINKS.items():
        shell = sink["sink_kind"] == "os.system"
        findings.append(
            _finding(f"bandit:0:{line}a", "B605" if shell else "B603", sink["span"], snapshot)
        )
        if line not in (7, 11, 12):
            findings.append(_finding(f"bandit:0:{line}b", "B607", sink["span"], snapshot))
        for index, item in enumerate(sink["args"][0].get("sequence_items") or []):
            evidence.append(
                _finding(f"semgrep-evidence:{line}e{index}", "x.st-argv-element", item, snapshot)
            )
            if line != 10:
                evidence.append(
                    _finding(
                        f"semgrep-evidence:{line}c{index}",
                        "x.st-argv-constant-element",
                        item,
                        snapshot,
                    )
                )
    return PipelineResult(
        status="completed",
        steps={
            name: {"status": "completed", "exit_code": 0, "argv": ["scripted-tool"]}
            for name in ("semgrep", "bandit", "codeql", "semgrep-evidence", "codeql-evidence")
        },
        findings=findings,
        codeql_query_files=kwargs["codeql_query_sha256"],
        codeql_pack_manifest=(kwargs["repository_root"] / PACK / "qlpack.yml").read_text(
            encoding="utf-8"
        ),
        evidence_findings=evidence,
    )


def register(monkeypatch: pytest.MonkeyPatch, *names: str) -> None:
    """Make the named (unregistered) profiles loadable by name for this test."""
    settings = get_settings()
    extended = settings.model_copy(
        update={
            "scan_profiles": {
                **settings.scan_profiles,
                **{name: f"profiles/{name}/profile.json" for name in names},
            }
        }
    )
    monkeypatch.setattr(scan_module, "get_settings", lambda: extended)


def run_scan(engine: Engine, profile: str) -> dict[int, dict[str, Any]]:
    """Scan SOURCE with `profile`; the stored assessments keyed by the start line of their call."""
    settings = get_settings()
    storage = FakeStorage()
    scan_id = uuid.UUID(_scan(engine, storage, {"app.py": SOURCE}, profile))
    status = scan_module.execute_scan(
        scan_id,
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=pipeline,
        invoke_fn=_never_invoked,
        analyze_fn=_empty_pass,
        pass_fn=_empty_member_pass,
    )
    assert status == "completed"
    with Session(engine) as session:
        artifacts = session.get_one(Scan, scan_id).artifacts
        rows = session.execute(
            select(LocationUnit, UnitAssessment)
            .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
            .where(LocationUnit.scan_id == scan_id)
        ).all()
    stored = {unit.unit_key: row for unit, row in rows}
    data = {
        kind: json.loads(
            storage.objects[(settings.s3_bucket, artifacts[f"python/{kind}.json"]["key"])]
        )
        for kind in ("units", "assessments")
    }
    units = {unit["unit_id"]: unit for unit in data["units"]}
    out = {}
    for assessment in data["assessments"]:
        line = units[assessment["unit_id"]]["sink_span"]["startLine"]
        assert stored[assessment["unit_id"]].evidence == assessment
        assert stored[assessment["unit_id"]].disposition == assessment["disposition"]
        out[line] = assessment
    return out


def test_the_record_key_adds_a_record_and_changes_no_decision(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    standard_pack: None,  # noqa: F811
) -> None:
    register(monkeypatch, PY_V03)
    plain = run_scan(engine, PY_V03)

    def with_record(root: Any, manifest: str) -> Any:
        loaded = load_any_profile(root, manifest)
        assert isinstance(loaded, ScanProfile)
        python = loaded.configs["python"]
        adjudication = {**python["adjudication"], "assumption_record": er.RECORD_VERSION}
        configs = {**loaded.configs, "python": {**python, "adjudication": adjudication}}
        return dataclasses.replace(loaded, configs=configs)

    monkeypatch.setattr(scan_module, "load_any_profile", with_record)
    recorded = run_scan(engine, PY_V03)
    assert plain.keys() == recorded.keys() == set(SINKS)
    assert {line for line, a in plain.items() if a["disposition"] == "filtered"} == (
        FILTERED_BY_PY_V03
    )
    states = {}
    for line, before in plain.items():
        after = recorded[line]
        record = after["adjudication"]["evidence_record"]
        rest = {k: v for k, v in after["adjudication"].items() if k != "evidence_record"}
        assert rest == before["adjudication"]
        assert {k: v for k, v in after.items() if k != "adjudication"} == {
            k: v for k, v in before.items() if k != "adjudication"
        }
        derived = derive(before["adjudication"], disposition=before["disposition"])
        assert record["state"] == derived["state"]
        assert record["filtered"] is (before["disposition"] == "filtered")
        assert record["decided_by"] is None
        states[line] = record["state"]
    assert states == {
        6: "not_enough_evidence",
        7: "safe_on_evidence",
        8: "conditional",
        9: "safe_on_evidence",
        10: None,
        11: "not_enough_evidence",
        12: "not_enough_evidence",
    }
