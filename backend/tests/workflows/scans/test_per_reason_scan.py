"""Profile command-injection-v0.7: a whole Python scan adjudicated reason by reason (rule G8).

The scanners are scripted at the pipeline boundary; snapshot handling, the Python sink locator,
reconciliation, assessment, adjudication, persistence and the SARIF export are the real code. The
same input is scanned with command-injection-v0.6: units, alerts and priorities are the same, and
the only decisions that differ are the calls whose argument list both sources prove constant.
"""

import hashlib
import json
import shutil
import uuid
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.scanners import bandit
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import load_profile
from app.scanners.provenance import pinned_file
from app.scanners.semgrep import stage_rule
from app.triage import adjudicate as adj
from app.triage.sinks_python import locate_python_sinks
from app.workflows.scans import task as scan_module
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_legacy_golden import fixed_archive

ROOT = Path(__file__).resolve().parents[4]
# Line 5: a constant argument list. Line 6: one element is a parameter. Line 7: the interpreter
# and a literal. Line 8: a constant list whose call also has a CodeQL flow alert.
SOURCE = (
    "import subprocess\n"
    "import sys\n"
    "\n"
    "def build(tag):\n"
    '    subprocess.run(["git", "describe", "--tags"], check=True)\n'
    '    subprocess.run(["git", "tag", tag], check=True)\n'
    '    subprocess.run([sys.executable, "-V"])\n'
    '    subprocess.run(["make", "all"])\n'
)
SINKS = {sink["span"]["startLine"]: sink for sink in locate_python_sinks("app.py", SOURCE)}


def _finding(raw_id: str, rule_id: str, region: Any, snapshot: str, severity: str = "LOW") -> Any:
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
        "raw_result": {"properties": {"issue_severity": severity, "issue_confidence": "HIGH"}},
    }


def pipeline(argv_status: str = "completed") -> Any:
    """Bandit B603 on every call and B607 on the literal programs; Semgrep's argv evidence."""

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
        findings = []
        for line, sink in SINKS.items():
            findings.append(_finding(f"bandit:0:{line}a", "B603", sink["span"], snapshot))
            if line != 7:
                findings.append(_finding(f"bandit:0:{line}b", "B607", sink["span"], snapshot))
        findings.append(
            _finding(
                "codeql:0:0", "py/command-line-injection", SINKS[8]["args"][0]["span"], snapshot
            )
        )
        evidence = []
        if kwargs.get("semgrep_evidence") is not None:
            steps["semgrep-evidence"] = {**step, "status": argv_status}
            for line, sink in SINKS.items():
                for index, item in enumerate(sink["args"][0].get("sequence_items", [])):
                    evidence.append(
                        _finding(
                            f"semgrep-evidence:{line}e{index}", "x.st-argv-element", item, snapshot
                        )
                    )
                    if not (line == 6 and index == 2):
                        evidence.append(
                            _finding(
                                f"semgrep-evidence:{line}c{index}",
                                "x.st-argv-constant-element",
                                item,
                                snapshot,
                            )
                        )
        if kwargs.get("codeql_evidence") is not None:
            # The control query reports the flow and the evidence query still does: G1 is silent.
            steps["codeql-evidence"] = dict(step)
            region = SINKS[8]["args"][0]["span"]
            evidence += [
                _finding("codeql-evidence:c0", "st/cwe-78/none", region, snapshot),
                _finding("codeql-evidence:e0", "st/cwe-78/all", region, snapshot),
            ]
        return PipelineResult(
            status="completed",
            steps=steps,  # type: ignore[arg-type]
            findings=findings,
            codeql_query_files=kwargs["codeql_query_sha256"],
            codeql_pack_manifest="name: codeql/queries\n",
            evidence_findings=evidence,
        )

    return run


def _scan(engine: Engine, profile: str, argv_status: str = "completed") -> tuple[uuid.UUID, Any]:
    """Run one scan; return its ID and stored assessments keyed by the start line of their call."""
    storage = FakeStorage()
    archive = fixed_archive({"app.py": SOURCE})
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name="Per-reason adjudication")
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
    status = scan_module.execute_scan(
        scan_id,
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=pipeline(argv_status),
    )
    assert status == "completed"
    with Session(engine) as session:
        stored = session.get_one(Scan, scan_id)
        keys = {
            name: stored.artifacts[f"python/{name}.json"]["key"]
            for name in ("assessments", "units")
        }
    bucket = get_settings().s3_bucket
    assessments = json.loads(storage.objects[(bucket, keys["assessments"])])
    units = {u["unit_id"]: u for u in json.loads(storage.objects[(bucket, keys["units"])])}
    by_line: dict[int, list[Any]] = {}
    for item in assessments:
        by_line.setdefault(units[item["unit_id"]]["sink_span"]["startLine"], []).append(item)
    return scan_id, by_line


def _dispositions(by_line: Any) -> dict[int, set[str]]:
    return {line: {item["disposition"] for item in items} for line, items in by_line.items()}


def test_v0_7_filters_only_the_constant_lists_without_a_flow_claim(engine: Engine):
    _, v07 = _scan(engine, "command-injection-v0.7")
    assert _dispositions(v07) == {5: {"filtered"}, 6: {"review"}, 7: {"filtered"}, 8: {"review"}}
    (constant,) = {json.dumps(item["adjudication"]) for item in v07[5]}
    decision = json.loads(constant)
    assert decision["version"] == adj.PER_REASON_ADJUDICATION_VERSION
    assert decision["rules"] == [adj.CONSTANT_ARGV]
    assert {r["status"] for r in decision["reasons"]} == {"refuted", "refuted_under_assumption"}
    # A parameter in the list: the project's own proof fails, so no reason is answered.
    (open_element,) = {json.dumps(item["adjudication"]) for item in v07[6]}
    kept = json.loads(open_element)
    assert kept["kept_because"] == [adj.NO_EVIDENCE]
    assert kept["examined"] == {"constant_argv": "element_not_constant"}
    # The constant list at line 8 meets a CodeQL flow that its evidence query still reports.
    reasons = v07[8][0]["adjudication"]["reasons"]
    assert {(r["tool"], r["status"]) for r in reasons} == {
        ("bandit", "refuted"),
        ("bandit", "refuted_under_assumption"),
        ("codeql", "contradicted"),
    }


def test_the_same_input_under_v0_6_differs_only_in_the_decisions(engine: Engine):
    _, v06 = _scan(engine, "command-injection-v0.6")
    _, v07 = _scan(engine, "command-injection-v0.7")
    assert set(v06) == set(v07) == {5, 6, 7, 8}
    assert {line: {"review"} for line in v06} == _dispositions(v06)
    for line in v06:
        for old, new in zip(v06[line], v07[line], strict=True):
            assert (old["unit_id"], old["priority"]) == (new["unit_id"], new["priority"])
            assert old["candidate"] == new["candidate"]


def test_a_partial_semgrep_evidence_step_filters_nothing(engine: Engine):
    _, v07 = _scan(engine, "command-injection-v0.7", argv_status="partial")
    assert _dispositions(v07) == {5: {"review"}, 6: {"review"}, 7: {"review"}, 8: {"review"}}
    assert v07[5][0]["adjudication"]["kept_because"] == [adj.EVIDENCE_STEP_FAILED]


def test_the_exported_sarif_gives_each_alert_its_reason(engine: Engine, client: TestClient):
    scan_id, _ = _scan(engine, "command-injection-v0.7")
    sarif = client.get(f"/api/v1/scans/{scan_id}/report.sarif").json()
    reasons = {
        (
            result["ruleId"],
            result["locations"][0]["physicalLocation"]["region"]["startLine"],
        ): result["properties"]["securityTriage"].get("reason")
        for run in sarif["runs"]
        for result in run["results"]
    }
    assert reasons[("B607", 5)] == {
        "status": "refuted_under_assumption",
        "claimFamily": "audit",
        "refutedBy": adj.CONSTANT_ARGV,
        "keptBecause": None,
    }
    assert reasons[("B603", 6)]["status"] == "open"
    assert reasons[("py/command-line-injection", 8)]["keptBecause"] == (
        adj.CONSTANT_PROOF_CONTRADICTED
    )


def test_v0_7_differs_from_v0_6_only_in_the_python_adjudication_block():
    settings = get_settings()
    v7 = load_profile(ROOT, settings.scan_profiles["command-injection-v0.7"])
    v6 = load_profile(ROOT, settings.scan_profiles["command-injection-v0.6"])
    python7, python6 = v7.configs["python"], v6.configs["python"]
    assert {k for k in python7.keys() | python6.keys() if python7.get(k) != python6.get(k)} == {
        "adjudication",
        "config_id",
        "purpose",
    }
    adjudication7, adjudication6 = python7["adjudication"], python6["adjudication"]
    assert adjudication7["reasons"] == "per-reason-v1"
    assert {k: v for k, v in adjudication7.items() if k not in {"reasons", "semgrep_evidence"}} == {
        k: v for k, v in adjudication6.items() if k != "semgrep_evidence"
    }
    evidence7, evidence6 = adjudication7["semgrep_evidence"], adjudication6["semgrep_evidence"]
    for key in ("baseline_rule", "evidence_rule", "dead_code_rule"):
        assert evidence7[key] == evidence6[key]
    assert v7.configs["javascript"] == v6.configs["javascript"]
    assert v7.policy == v6.policy and v7.rule_claims == v6.rule_claims
    # The dead-branch rules of version 0.2 are those of version 0.1, byte for byte.
    old = (ROOT / evidence6["rules"]["path"]).read_text(encoding="utf-8")
    new = (ROOT / evidence7["rules"]["path"]).read_text(encoding="utf-8")
    old_rules = old[old.index("rules:\n") :].rstrip("\n")
    assert old_rules in new
