"""Profile command-injection-v0.8: a whole Python scan with rule G9 and Joern as second source.

The scanners and Joern are scripted at their process boundary; snapshot handling, the Python sink
locator, reconciliation, assessment, the constant-origin proof, the Joern adapter, adjudication and
persistence are the real code. The same input under command-injection-v0.7 has the same units,
priorities and candidates; only the calls the proof holds for and Joern confirms differ.
"""

import hashlib
import json
import shutil
import uuid
from pathlib import Path
from typing import Any

from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.scanners import bandit
from app.scanners.pipeline import PipelineResult
from app.scanners.process import ProcessRecord
from app.scanners.provenance import pinned_file
from app.scanners.semgrep import stage_rule
from app.triage import adjudicate as adj
from app.triage.sinks_python import locate_python_sinks
from app.workflows.scans import task as scan_module
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_legacy_golden import fixed_archive
from tests.workflows.scans.test_per_reason_scan import _finding

# Line 5: a literal program without a shell. Line 7: a shell string formatted with a local literal.
# Line 8: the same string with a parameter. Line 9: a constant argument list (rule G8's ground).
SOURCE = (
    "import os\n"
    "import subprocess\n"
    "\n"
    "def build(tag):\n"
    '    subprocess.check_output("hostname")\n'
    '    script = "install.sh"\n'
    '    os.system("rm -f %s" % script)\n'
    '    os.system("rm -f %s" % tag)\n'
    '    subprocess.run(["git", "describe"], check=True)\n'
)
SINKS = {sink["span"]["startLine"]: sink for sink in locate_python_sinks("app.py", SOURCE)}
HOSTNAME, SCRIPT, PARAMETER, ARGV = 5, 7, 8, 9


def pipeline() -> Any:
    """Bandit's pattern alerts on every call and Semgrep's argv evidence for the list at line 9."""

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
        findings = [
            _finding("bandit:0:5a", "B603", SINKS[HOSTNAME]["span"], snapshot),
            _finding("bandit:0:5b", "B607", SINKS[HOSTNAME]["span"], snapshot),
            _finding("bandit:0:7a", "B605", SINKS[SCRIPT]["span"], snapshot, "HIGH"),
            _finding("bandit:0:8a", "B605", SINKS[PARAMETER]["span"], snapshot, "HIGH"),
            _finding("bandit:0:9a", "B603", SINKS[ARGV]["span"], snapshot),
            _finding("bandit:0:9b", "B607", SINKS[ARGV]["span"], snapshot),
        ]
        evidence = []
        if kwargs.get("semgrep_evidence") is not None:
            steps["semgrep-evidence"] = dict(step)
            for index, item in enumerate(SINKS[ARGV]["args"][0]["sequence_items"]):
                for rule in ("x.st-argv-element", "x.st-argv-constant-element"):
                    evidence.append(
                        _finding(f"semgrep-evidence:{rule}:{index}", rule, item, snapshot)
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

    return run


def joern(*confirmed: int, available: bool = True, seen: list[Any] | None = None) -> Any:
    """Joern at its process boundary: confirms the seeds on the given lines, or is not installed."""

    def invoke(argv, cwd, output_dir, name, timeout, env=None) -> ProcessRecord:
        command = [str(item) for item in argv]
        if not available:
            return {"status": "failed", "error": "[Errno 2] No such file or directory: 'joern'"}
        if command[0] == "joern":
            params = dict(item.split("=", 1) for item in command if "=" in item)
            seeds = json.loads(Path(params["seedsFile"]).read_text(encoding="utf-8"))
            if seen is not None:
                seen.extend(seeds)
            rows = [
                {
                    "path": path,
                    "line": line,
                    "sink": sink,
                    "status": "confirmed" if line in confirmed else "not_confirmed",
                    "reason": "",
                }
                for path, line, sink in seeds
            ]
            Path(params["outFile"]).write_text(json.dumps(rows), encoding="utf-8")
        return {"status": "completed", "exit_code": 0, "seconds": 1.0}

    return invoke


def _scan(engine: Engine, profile: str, invoke_fn: Any) -> dict[int, list[Any]]:
    """Run one scan; return its stored assessments keyed by the start line of their call."""
    storage = FakeStorage()
    archive = fixed_archive({"app.py": SOURCE})
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name="Constant origin")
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
        run_pipeline_fn=pipeline(),
        invoke_fn=invoke_fn,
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
    return by_line


def _dispositions(by_line: Any) -> dict[int, set[str]]:
    return {line: {item["disposition"] for item in items} for line, items in by_line.items()}


def test_v0_8_filters_the_constant_commands_joern_confirms(engine: Engine):
    seeds: list[Any] = []
    v08 = _scan(engine, "command-injection-v0.8", joern(HOSTNAME, SCRIPT, seen=seeds))
    assert _dispositions(v08) == {
        HOSTNAME: {"filtered"},
        SCRIPT: {"filtered"},
        PARAMETER: {"review"},
        ARGV: {"filtered"},
    }
    # Joern is asked only about the calls the project's proof holds for.
    assert sorted(line for _, line, _ in seeds) == [HOSTNAME, SCRIPT, ARGV]
    hostname = v08[HOSTNAME][0]["adjudication"]
    assert hostname["version"] == adj.ORIGIN_ADJUDICATION_VERSION
    assert hostname["rules"] == [adj.CONSTANT_ORIGIN]
    assert hostname["assumptions"] == ["A1"]
    assert [e["tool"] for e in hostname["evidence"]] == ["security-triage", "joern"]
    script = v08[SCRIPT][0]["adjudication"]
    assert script["rules"] == [adj.CONSTANT_ORIGIN]
    assert "assumptions" not in script
    # The constant list is still rule G8's, by the project's parser and Semgrep.
    assert v08[ARGV][0]["adjudication"]["rules"] == [adj.CONSTANT_ARGV]
    parameter = v08[PARAMETER][0]["adjudication"]
    assert parameter["examined"]["constant_origin"] == "parameter"
    assert parameter["kept_because"] == [adj.NO_EVIDENCE]


def test_a_call_joern_does_not_confirm_is_kept(engine: Engine):
    v08 = _scan(engine, "command-injection-v0.8", joern(SCRIPT))
    assert _dispositions(v08)[HOSTNAME] == {"review"}
    assert v08[HOSTNAME][0]["adjudication"]["kept_because"] == [adj.ORIGIN_NOT_CONFIRMED]
    assert _dispositions(v08)[SCRIPT] == {"filtered"}


def test_without_joern_in_the_image_g9_filters_nothing(engine: Engine):
    v08 = _scan(engine, "command-injection-v0.8", joern(available=False))
    assert _dispositions(v08) == {
        HOSTNAME: {"review"},
        SCRIPT: {"review"},
        PARAMETER: {"review"},
        ARGV: {"filtered"},
    }
    for line in (HOSTNAME, SCRIPT):
        record = v08[line][0]["adjudication"]
        assert record["kept_because"] == [adj.EVIDENCE_STEP_FAILED]
        assert {r["status"] for r in record["reasons"]} == {"not_checked"}


def test_the_same_input_under_v0_7_differs_only_in_the_decisions(engine: Engine):
    v07 = _scan(engine, "command-injection-v0.7", joern(HOSTNAME, SCRIPT))
    v08 = _scan(engine, "command-injection-v0.8", joern(HOSTNAME, SCRIPT))
    assert _dispositions(v07) == {
        HOSTNAME: {"review"},
        SCRIPT: {"review"},
        PARAMETER: {"review"},
        ARGV: {"filtered"},
    }
    assert set(v07) == set(v08)
    for line in v07:
        for old, new in zip(v07[line], v08[line], strict=True):
            assert (old["unit_id"], old["priority"]) == (new["unit_id"], new["priority"])
            assert old["candidate"] == new["candidate"]
    assert v07[HOSTNAME][0]["adjudication"]["version"] == adj.PER_REASON_ADJUDICATION_VERSION
