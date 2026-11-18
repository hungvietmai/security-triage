"""Profile command-injection-v0.4: a whole scan with the CodeQL construction evidence (rule G5).

The scanners are scripted at the pipeline boundary; snapshot handling, the sink locator's
parsing, reconciliation, assessment, adjudication and persistence are the real code. The same
input is scanned with command-injection-v0.3, so the only difference allowed is rule G5.
"""

import hashlib
import json
import shutil
import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.scanners import eslint
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import ProfileError, load_profile
from app.scanners.provenance import pinned_file
from app.scanners.semgrep import stage_rule
from app.triage import adjudicate as adj
from app.workflows.scans import analysis
from app.workflows.scans import task as scan_module
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_legacy_golden import fixed_archive

ROOT = Path(__file__).resolve().parents[4]
# Line 3: a command of a constant and a number. Line 4: a constant. Line 5: built from input.
SOURCE = (
    "const cp = require('child_process');\n"
    "function run(name) {\n"
    "  cp.exec('kill ' + process.pid);\n"
    "  cp.exec('ls -l');\n"
    "  cp.exec('rm ' + name);\n"
    "}\n"
)
NUMERIC, CONSTANT, TAINTED = (
    "cp.exec('kill ' + process.pid)",
    "cp.exec('ls -l')",
    "cp.exec('rm ' + name)",
)
CONTROL, EVIDENCE = "st/cwe-78-js/shell-call", "st/cwe-78-js/constant-or-numeric"


def _position(offset: int) -> dict[str, int]:
    before = SOURCE[:offset]
    return {
        "line": before.count("\n") + 1,
        "col": len(before.rsplit("\n", 1)[-1]) + 1,
        "offset": offset,
    }


def _span(text: str) -> dict[str, int]:
    start, end = _position(SOURCE.index(text)), _position(SOURCE.index(text) + len(text))
    return {
        "startLine": start["line"],
        "startColumn": start["col"],
        "endLine": end["line"],
        "endColumn": end["col"],
    }


def _finding(raw_id: str, rule_id: str, region: Any, snapshot: str) -> Any:
    return {
        "raw_id": raw_id,
        "tool": raw_id.split(":")[0],
        "snapshot_sha256": snapshot,
        "rule_id": rule_id,
        "reported_path": "index.js",
        "reported_region": region,
        "reported_cwes": ["CWE-78"],
        "message": "command injection",
        "sink_identity": None,
        "mapping_status": "unresolved",
        "technical_verdict": "unresolved",
        "scope_verdict": "unresolved",
        "raw_result": {},
    }


def pipeline(evidence_status: str = "completed") -> Any:
    """Scripted scanners: ESLint on every call, a flow to the built command, both evidence steps."""

    def run(**kwargs: Any) -> PipelineResult:
        output: Path = kwargs["output"]
        snapshot: str = kwargs["snapshot_sha256"]
        root: Path = kwargs["repository_root"]
        for index, rule in enumerate(kwargs["semgrep_rules"]):
            stage_rule(rule, output / f"rule-{index}.yaml", repository_root=root)
        shutil.copyfile(
            pinned_file(kwargs["eslint"]["config"], root), output / eslint.STAGED_CONFIG
        )
        step = {"status": "completed", "exit_code": 0, "argv": ["tool"]}
        steps = {"semgrep": dict(step), "codeql": dict(step), "eslint": dict(step)}
        argument = _span("'rm ' + name")
        findings = [
            _finding("semgrep:0:0", "tmp.detect-child-process", argument, snapshot),
            _finding("codeql:0:0", "js/command-line-injection", argument, snapshot),
        ] + [
            _finding(f"eslint:0:{i}", "security/detect-child-process", _span(call), snapshot)
            for i, call in enumerate((NUMERIC, CONSTANT, TAINTED))
        ]
        evidence = []
        if kwargs.get("semgrep_evidence") is not None:
            steps["semgrep-evidence"] = dict(step)
            evidence.append(
                _finding(
                    "semgrep-evidence:0:0",
                    "tmp.semgrep-evidence.st-js-constant-command",
                    _span(CONSTANT),
                    snapshot,
                )
            )
        if kwargs.get("codeql_evidence") is not None:
            steps["codeql-evidence"] = {**step, "status": evidence_status}
            evidence += [
                _finding(f"codeql-evidence:c{i}", CONTROL, _span(call), snapshot)
                for i, call in enumerate((NUMERIC, CONSTANT, TAINTED))
            ] + [
                _finding(f"codeql-evidence:e{i}", EVIDENCE, _span(call), snapshot)
                for i, call in enumerate((NUMERIC, CONSTANT))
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


def locator(argv: Any, cwd: Path, output: Path, name: str, timeout: float, env: Any = None) -> Any:
    results = [
        {
            "check_id": "rules.sink-locator-v1-child-process-namespace",
            "path": "index.js",
            "start": _position(SOURCE.index(call)),
            "end": _position(SOURCE.index(call) + len(call)),
        }
        for call in (NUMERIC, CONSTANT, TAINTED)
    ]
    (output / "sink-locator-v0.json").write_text(json.dumps({"results": results}), encoding="utf-8")
    return {"status": "completed", "exit_code": 0}


def _scan(engine: Engine, profile: str, evidence_status: str = "completed") -> dict[int, Any]:
    """Run one scan; return its stored assessments keyed by the start line of their call."""
    storage = FakeStorage()
    archive = fixed_archive({"index.js": SOURCE})
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name="Construction evidence")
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
        run_pipeline_fn=pipeline(evidence_status),
        invoke_fn=locator,
    )
    assert status == "completed"
    with Session(engine) as session:
        stored = session.get_one(Scan, scan_id)
        key = stored.artifacts["javascript/assessments.json"]["key"]
        units_key = stored.artifacts["javascript/units.json"]["key"]
        findings_key = stored.artifacts["javascript/findings.json"]["key"]
    bucket = get_settings().s3_bucket
    assessments = json.loads(storage.objects[(bucket, key)])
    units = {u["unit_id"]: u for u in json.loads(storage.objects[(bucket, units_key)])}
    findings = json.loads(storage.objects[(bucket, findings_key)])
    by_line: dict[int, Any] = {}
    for item in assessments:
        line = units[item["unit_id"]]["sink_span"]["startLine"]
        by_line.setdefault(line, []).append(item)
    # Every original alert is kept, in exactly one unit.
    assert sorted(f["raw_id"] for f in findings) == sorted(
        raw for unit in units.values() for raw in unit["raw_finding_ids"]
    )
    return by_line


def test_a_v0_4_scan_filters_the_proven_numeric_command_and_keeps_the_rest(engine: Engine):
    v04 = _scan(engine, "command-injection-v0.4")
    numeric = {item["disposition"] for item in v04[3]}
    assert numeric == {"filtered"}
    (record,) = {json.dumps(item["adjudication"]["evidence"]) for item in v04[3]}
    assert json.loads(record)[0]["rule"] == adj.JS_CONSTANT_OR_NUMERIC_COMMAND
    assert {item["adjudication"]["version"] for items in v04.values() for item in items} == {
        "adjudicate-v0.4"
    }
    # The constant command is proven by both JavaScript rules.
    assert {tuple(item["adjudication"]["rules"]) for item in v04[4]} == {
        (adj.JS_CONSTANT_COMMAND, adj.JS_CONSTANT_OR_NUMERIC_COMMAND)
    }
    # The command built from input is examined, not proven, and claimed by two flow rules.
    assert {item["disposition"] for item in v04[5]} == {"review"}
    assert {tuple(item["adjudication"]["kept_because"]) for item in v04[5]} == {
        (adj.COMMAND_NOT_PROVEN,)
    }


def test_the_same_input_under_v0_3_differs_only_by_the_new_rule(engine: Engine):
    v03, v04 = _scan(engine, "command-injection-v0.3"), _scan(engine, "command-injection-v0.4")
    assert set(v03) == set(v04) == {3, 4, 5}
    for line in v03:
        for old, new in zip(v03[line], v04[line], strict=True):
            without_new = [
                rule
                for rule in new["adjudication"]["rules"]
                if rule != adj.JS_CONSTANT_OR_NUMERIC_COMMAND
            ]
            assert without_new == old["adjudication"]["rules"]
            assert ("filtered" if without_new else "review") == old["disposition"]
            assert new["priority"] == old["priority"]
    assert {item["disposition"] for item in v03[3]} == {"review"}


def test_a_failed_evidence_step_filters_nothing_new(engine: Engine):
    v04 = _scan(engine, "command-injection-v0.4", evidence_status="failed")
    assert {item["disposition"] for item in v04[3]} == {"review"}
    assert {tuple(item["adjudication"]["kept_because"]) for item in v04[3]} == {
        (adj.EVIDENCE_STEP_FAILED,)
    }


def test_the_repository_v0_4_profile_pins_the_pack_and_reuses_the_v0_3_python_config():
    settings = get_settings()
    v04 = load_profile(ROOT, settings.scan_profiles["command-injection-v0.4"])
    v03 = load_profile(ROOT, settings.scan_profiles["command-injection-v0.3"])
    assert v04.configs["python"] == v03.configs["python"]
    javascript = v04.configs["javascript"]
    spec = javascript["adjudication"]["codeql_construction_evidence"]
    assert (spec["control_rule"], spec["evidence_rule"]) == (CONTROL, EVIDENCE)
    for query, digest in spec["query_sha256"].items():
        assert (
            hashlib.sha256((ROOT / spec["query_pack"] / query).read_bytes()).hexdigest() == digest
        )
    without = {
        **javascript,
        "adjudication": {
            k: v
            for k, v in javascript["adjudication"].items()
            if k != "codeql_construction_evidence"
        },
    }
    v03_javascript = {**v03.configs["javascript"]}
    for name in ("config_id", "purpose"):
        without.pop(name)
        v03_javascript.pop(name)
    assert without == v03_javascript
    assert analysis.codeql_evidence_spec(javascript) == spec


def test_a_language_config_with_two_codeql_evidence_packs_is_refused(tmp_path: Path):
    both = {"adjudication": {"codeql_evidence": {"q": 1}, "codeql_construction_evidence": {"q": 2}}}
    with pytest.raises(ValueError, match="two CodeQL evidence packs"):
        analysis.codeql_evidence_spec(both)
    source = ROOT / "profiles" / "command-injection-v0.4"
    manifest = json.loads((source / "profile.json").read_bytes())
    config = json.loads((source / "javascript.json").read_bytes())
    config["adjudication"]["codeql_evidence"] = dict(
        config["adjudication"]["codeql_construction_evidence"]
    )
    for relative in manifest["files"]:
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, target)
    data = json.dumps(config).encode()
    (tmp_path / "profiles/command-injection-v0.4/javascript.json").write_bytes(data)
    manifest["files"]["profiles/command-injection-v0.4/javascript.json"] = hashlib.sha256(
        data
    ).hexdigest()
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ProfileError, match="two CodeQL evidence packs"):
        load_profile(tmp_path, "manifest.json")
