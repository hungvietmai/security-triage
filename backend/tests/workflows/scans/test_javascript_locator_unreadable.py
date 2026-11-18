"""A located JavaScript call the sink reader cannot take apart leaves the scan partial, not failed.

Regression: on two held-out npm packages (electerm, mt7688-wiscan) the sink locator reported an
`exec(...)` call whose callback holds a regular expression with a quote, `_call_parts` could not
split it, and the whole scan failed with "Located JavaScript sink is not a call expression", so the
reviewer got no item at all. The scanners are scripted at the pipeline boundary; snapshot handling,
the locator's parsing, reconciliation, adjudication and persistence are the real code. The source
below is synthetic.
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
from app.scanners.provenance import pinned_file
from app.scanners.semgrep import stage_rule
from app.triage import adjudicate as adj
from app.workflows.scans import task as scan_module
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_legacy_golden import fixed_archive

SOURCE = (
    "const cp = require('child_process');\n"
    "function list(intf, done) {\n"
    "  cp.exec('iwinfo ' + intf + ' scan', function (error, stdout) {\n"
    "    done(stdout.replace(/\"/g, ''));\n"
    "  });\n"
    "  cp.exec('ls -l');\n"
    "}\n"
)
UNREADABLE = SOURCE[SOURCE.index("cp.exec('iwinfo") : SOURCE.index("  cp.exec('ls") - 2]
CONSTANT = "cp.exec('ls -l')"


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


def _pipeline(**kwargs: Any) -> PipelineResult:
    """Semgrep and ESLint on both calls; both evidence steps prove the constant command."""
    output: Path = kwargs["output"]
    snapshot: str = kwargs["snapshot_sha256"]
    root: Path = kwargs["repository_root"]
    for index, rule in enumerate(kwargs["semgrep_rules"]):
        stage_rule(rule, output / f"rule-{index}.yaml", repository_root=root)
    shutil.copyfile(pinned_file(kwargs["eslint"]["config"], root), output / eslint.STAGED_CONFIG)
    step = {"status": "completed", "exit_code": 0, "argv": ["tool"]}
    steps = {"semgrep": dict(step), "codeql": dict(step), "eslint": dict(step)}
    findings = [
        _finding("semgrep:0:0", "tmp.detect-child-process", _span("'iwinfo ' + intf"), snapshot),
    ] + [
        _finding(f"eslint:0:{i}", "security/detect-child-process", _span(call), snapshot)
        for i, call in enumerate((UNREADABLE, CONSTANT))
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
        steps["codeql-evidence"] = dict(step)
        evidence += [
            _finding("codeql-evidence:c0", "st/cwe-78-js/shell-call", _span(CONSTANT), snapshot),
            _finding(
                "codeql-evidence:e0", "st/cwe-78-js/constant-or-numeric", _span(CONSTANT), snapshot
            ),
        ]
    return PipelineResult(
        status="completed",
        steps=steps,  # type: ignore[arg-type]
        findings=findings,
        codeql_query_files=kwargs["codeql_query_sha256"],
        codeql_pack_manifest="name: codeql/queries\n",
        evidence_findings=evidence,
    )


def _locator(calls: tuple[str, ...]) -> Any:
    def invoke(
        argv: Any, cwd: Path, output: Path, name: str, timeout: float, env: Any = None
    ) -> Any:
        results = [
            {
                "check_id": "rules.sink-locator-v1-child-process-namespace",
                "path": "index.js",
                "start": _position(SOURCE.index(call)),
                "end": _position(SOURCE.index(call) + len(call)),
            }
            for call in calls
        ]
        (output / "sink-locator-v0.json").write_text(
            json.dumps({"results": results}), encoding="utf-8"
        )
        return {"status": "completed", "exit_code": 0}

    return invoke


def _scan(engine: Engine, profile: str, calls: tuple[str, ...]) -> tuple[str, Any, list[Any]]:
    """Run one scan; return its status, its sink-locator step record and its stored assessments."""
    storage = FakeStorage()
    archive = fixed_archive({"index.js": SOURCE})
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name="Unreadable call")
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
        run_pipeline_fn=_pipeline,
        invoke_fn=_locator(calls),
    )
    with Session(engine) as session:
        stored = session.get_one(Scan, scan_id)
        assert stored.status == status
        artifacts = stored.artifacts
    bucket = get_settings().s3_bucket
    assessments = json.loads(
        storage.objects[(bucket, artifacts["javascript/assessments.json"]["key"])]
    )
    units = json.loads(storage.objects[(bucket, artifacts["javascript/units.json"]["key"])])
    findings = json.loads(storage.objects[(bucket, artifacts["javascript/findings.json"]["key"])])
    run = json.loads(storage.objects[(bucket, artifacts["javascript/run.json"]["key"])])
    step = run["steps"]["sink-locator"]
    # Every original alert is kept, in exactly one unit.
    assert sorted(f["raw_id"] for f in findings) == sorted(
        raw for unit in units for raw in unit["raw_finding_ids"]
    )
    return status, step, assessments


@pytest.mark.parametrize(
    ("profile", "rule"),
    [
        ("command-injection-v0.3", adj.JS_CONSTANT_COMMAND),
        ("command-injection-v0.4", adj.JS_CONSTANT_OR_NUMERIC_COMMAND),
    ],
)
def test_an_unreadable_located_call_makes_the_scan_partial_and_filters_nothing(
    engine: Engine, profile: str, rule: str
) -> None:
    # Control: without the unreadable call the run is complete and the constant command is
    # filtered, so a kept item below is kept because the run is incomplete, not by chance.
    status, locator, assessments = _scan(engine, profile, (CONSTANT,))
    assert status == "completed" and locator["status"] == "completed"
    filtered = [item for item in assessments if item["disposition"] == "filtered"]
    assert filtered and all(rule in item["adjudication"]["rules"] for item in filtered)

    status, locator, assessments = _scan(engine, profile, (UNREADABLE, CONSTANT))
    assert status == "partial"
    assert locator["status"] == "partial"
    assert locator["error"].startswith("1 located JavaScript call(s)")
    assert assessments and {item["disposition"] for item in assessments} == {"review"}
    kept = [
        item for item in assessments if adj.RUN_INCOMPLETE in item["adjudication"]["kept_because"]
    ]
    assert kept
