"""A comment in a located call's arguments must not let G4 filter an alert of an inner call.

Candidate int2, S6 (found by the independent review of the mapping patch; present in the default
mapping with both keys off). The input is the reviewer's: with only the OUTER call located, a
comment holding a parenthesis made the locator read the whole text as argument 0, the constant-
command proof of the outer call then applied to the alert of the inner `execFile("sh", ["-c",
req.query.cmd])`, and rule G4 filtered it. The call is now unreadable: the run is partial and
nothing is filtered. The scanners are scripted at the pipeline boundary; snapshot handling, the
locator's reading, reconciliation, adjudication and persistence are the real code.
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

OUTER = 'cp.exec(/* ( */ "echo ok", () => other.execFile("sh", ["-c", req.query.cmd]) /* ) */)'
INNER_VALUE = "req.query.cmd"
SOURCE = (
    "const cp = require('child_process');\n"
    "const other = require('child_process');\n"
    "function handler(req) {\n"
    f"  {OUTER};\n"
    "}\n"
)
# The same call without the comments: the control, a constant command the run proves.
CONTROL_CALL = 'cp.exec("echo ok")'
CONTROL = f"const cp = require('child_process');\nfunction handler() {{\n  {CONTROL_CALL};\n}}\n"


def _position(source: str, offset: int) -> dict[str, int]:
    before = source[:offset]
    return {
        "line": before.count("\n") + 1,
        "col": len(before.rsplit("\n", 1)[-1]) + 1,
        "offset": offset,
    }


def _span(source: str, text: str) -> dict[str, int]:
    start = _position(source, source.index(text))
    end = _position(source, source.index(text) + len(text))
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


def _pipeline(source: str, call: str, alert: str | None):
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
        findings = [
            _finding("eslint:0:0", "security/detect-child-process", _span(source, call), snapshot)
        ]
        if alert is not None:
            findings.insert(
                0,
                _finding("semgrep:0:0", "tmp.detect-child-process", _span(source, alert), snapshot),
            )
        evidence = []
        if kwargs.get("semgrep_evidence") is not None:
            steps["semgrep-evidence"] = dict(step)
            evidence.append(
                _finding(
                    "semgrep-evidence:0:0",
                    "tmp.semgrep-evidence.st-js-constant-command",
                    _span(source, call),
                    snapshot,
                )
            )
        if kwargs.get("codeql_evidence") is not None:
            steps["codeql-evidence"] = dict(step)
            evidence += [
                _finding(
                    "codeql-evidence:c0", "st/cwe-78-js/shell-call", _span(source, call), snapshot
                ),
                _finding(
                    "codeql-evidence:e0",
                    "st/cwe-78-js/constant-or-numeric",
                    _span(source, call),
                    snapshot,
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

    return run


def _locator(source: str, call: str) -> Any:
    def invoke(
        argv: Any, cwd: Path, output: Path, name: str, timeout: float, env: Any = None
    ) -> Any:
        results = [
            {
                "check_id": "rules.sink-locator-v1-child-process-namespace",
                "path": "index.js",
                "start": _position(source, source.index(call)),
                "end": _position(source, source.index(call) + len(call)),
            }
        ]
        (output / "sink-locator-v0.json").write_text(
            json.dumps({"results": results}), encoding="utf-8"
        )
        return {"status": "completed", "exit_code": 0}

    return invoke


def _scan(engine: Engine, profile: str, source: str, call: str, alert: str | None):
    storage = FakeStorage()
    archive = fixed_archive({"index.js": source})
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name="Comment split")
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
        run_pipeline_fn=_pipeline(source, call, alert),
        invoke_fn=_locator(source, call),
    )
    with Session(engine) as session:
        artifacts = session.get_one(Scan, scan_id).artifacts
    bucket = get_settings().s3_bucket
    assessments = json.loads(
        storage.objects[(bucket, artifacts["javascript/assessments.json"]["key"])]
    )
    run = json.loads(storage.objects[(bucket, artifacts["javascript/run.json"]["key"])])
    return status, run["steps"]["sink-locator"], assessments


@pytest.mark.parametrize(
    ("profile", "rule"),
    [
        ("command-injection-v0.3", adj.JS_CONSTANT_COMMAND),
        ("command-injection-v0.4", adj.JS_CONSTANT_OR_NUMERIC_COMMAND),
    ],
)
def test_a_comment_in_the_outer_call_does_not_let_g4_filter_the_inner_alert(
    engine: Engine, profile: str, rule: str
) -> None:
    # Control: a plain constant command is filtered by the rule, so a kept alert below is kept
    # because of the comment, not because the scripted evidence is missing.
    status, locator, assessments = _scan(engine, profile, CONTROL, CONTROL_CALL, None)
    assert status == "completed" and locator["status"] == "completed"
    filtered = [item for item in assessments if item["disposition"] == "filtered"]
    assert filtered and all(rule in item["adjudication"]["rules"] for item in filtered)

    # S6b: the call stays located (the run is complete), its arguments are unknown, and the
    # constant-command rule does not apply to it: nothing is filtered.
    status, locator, assessments = _scan(engine, profile, SOURCE, OUTER, INNER_VALUE)
    assert status == "completed" and locator["status"] == "completed"
    assert assessments, "the alerts must still be units"
    assert "filtered" not in {item["disposition"] for item in assessments}


@pytest.mark.parametrize("profile", ["command-injection-v0.3", "command-injection-v0.4"])
def test_alerts_at_a_call_with_unknown_arguments_still_merge_into_one_review_unit(
    engine: Engine, profile: str
) -> None:
    """An rpi-like case: tools agree at one call whose argument list holds a comment."""
    # Semgrep and ESLint both report the call itself; with the arguments unknown they must
    # still meet in ONE unit (tool agreement kept) that stays on the review list.
    status, locator, assessments = _scan(engine, profile, SOURCE, OUTER, OUTER)
    assert status == "completed" and locator["status"] == "completed"
    merged = [a for a in assessments if len(set(a.get("tools") or [])) >= 2]
    assert len(assessments) == 1 and len(merged) == 1, assessments
    assert merged[0]["disposition"] == "review"
