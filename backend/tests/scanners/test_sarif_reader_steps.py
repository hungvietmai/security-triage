"""The `sarif_reader` key through the step runners: off, every step is what it was; on, v2 reads."""

import json
from pathlib import Path
from typing import Any, cast

import pytest

from app.scanners import profile as profiles
from app.scanners.bandit import run_bandit
from app.scanners.eslint import FORMATTER, run_eslint
from app.scanners.passes import run_member_pass
from app.scanners.pipeline import PipelineResult, run_pipeline
from app.scanners.process import ProcessRecord
from app.scanners.provenance import digest
from app.scanners.sarif_reader import READER_V1, READER_V2
from app.scanners.semgrep import run_semgrep_evidence
from app.workflows.scans.analysis import _unanalysed

SNAPSHOT = "a" * 64
SKIPPED = {
    "level": "error",
    "message": {"text": "syntax error while parsing AST from file"},
    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "pkg/broken.py"}}}],
}
SYNTAX_ERROR = {
    "descriptor": {"id": "Syntax error"},
    "level": "warning",
    "message": {"text": "Syntax error at line pkg/py2.py:3:\n `print` was unexpected"},
}


def _sarif(tool: str, **invocation: Any) -> str:
    run = {
        "tool": {"driver": {"name": tool, "rules": []}},
        "invocations": [{"executionSuccessful": True, **invocation}],
        "results": [],
    }
    return json.dumps({"version": "2.1.0", "runs": [run]})


NATIVE_BANDIT = _sarif("Bandit", toolConfigurationNotifications=[SKIPPED])
SEMGREP_PARTIAL = _sarif("Semgrep OSS", toolExecutionNotifications=[SYNTAX_ERROR])


@pytest.fixture
def tree(tmp_path: Path) -> dict[str, Path]:
    folders = {name: tmp_path / name for name in ("repo", "source", "output")}
    for folder in folders.values():
        folder.mkdir()
    return folders


def _pin(root: Path, relative: str, text: str) -> dict[str, str]:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return {"path": relative, "sha256": digest(path)}


def _reading(record: ProcessRecord) -> dict[str, Any]:
    """The reading v2 stores in the step record (an extra key of `ProcessRecord`)."""
    reading: dict[str, Any] = cast(dict[str, Any], record)["sarif_run"]
    return reading


def _invoke(logs: dict[str, str]) -> Any:
    def invoke(argv, cwd, output, name, timeout, env=None) -> ProcessRecord:
        if name in logs:
            (output / f"{name}.sarif").write_text(logs[name], encoding="utf-8")
        if name.endswith("-version"):
            (output / f"{name}.stdout.log").write_text("bandit 1.9.4\n", encoding="utf-8")
        return {"argv": [str(item) for item in argv], "status": "completed", "exit_code": 0}

    return invoke


def _bandit(tree: dict[str, Path], **extra: Any) -> tuple[ProcessRecord, list[Any], bool]:
    return run_bandit(
        binary="bandit",
        source=tree["source"],
        output=tree["output"],
        snapshot_sha256=SNAPSHOT,
        repository_root=tree["repo"],
        config=_pin(tree["repo"], "bandit.ini", "[bandit]\n"),
        tests=["B602"],
        timeout_seconds=600,
        invoke_fn=_invoke({"bandit": NATIVE_BANDIT}),
        **extra,
    )


@pytest.mark.parametrize("extra", [{}, {"sarif_reader": None}, {"sarif_reader": READER_V1}])
def test_bandit_step_without_the_reader_is_the_step_it_was(tree, extra):
    record, findings, complete = _bandit(tree, **extra)
    # v1 does not read the configuration notifications Bandit's own formatter writes.
    assert (record["status"], complete, findings) == ("completed", True, [])
    assert set(record) == {"argv", "status", "exit_code", "raw_findings", "sarif_sha256"}


def test_bandit_step_read_by_v2_is_partial_and_keeps_the_reading(tree):
    record, findings, complete = _bandit(tree, sarif_reader=READER_V2)
    assert (record["status"], complete, findings) == ("partial", False, [])
    reading = _reading(record)
    assert reading["failed_files"] == ["pkg/broken.py"] and reading["files_known"]


def test_semgrep_evidence_step_stays_partial_and_its_error_is_kept(tree):
    arguments: dict[str, Any] = {
        "binary": "semgrep",
        "source": tree["source"],
        "output": tree["output"],
        "snapshot_sha256": SNAPSHOT,
        "repository_root": tree["repo"],
        "rules": _pin(tree["repo"], "rules/evidence.yaml", "rules: []\n"),
        "jobs": 1,
        "timeout_seconds": 600,
        "invoke_fn": _invoke({"semgrep-evidence": SEMGREP_PARTIAL}),
    }
    before, _, _ = run_semgrep_evidence(**arguments)
    after, _, complete = run_semgrep_evidence(**arguments, sarif_reader=READER_V2)
    # A syntax error is a file Semgrep did not analyse: the step is partial under both readers.
    assert (before["status"], after["status"], complete) == ("partial", "partial", False)
    reading = _reading(after)
    assert reading["failed_files"] == [] and not reading["files_known"]
    assert reading["message_paths"] == ["pkg/py2.py"]
    assert {key: value for key, value in after.items() if key != "sarif_run"} == before


def test_eslint_step_read_by_v2_names_the_file_below_the_source_root(tree):
    base = tree["source"].resolve().as_uri()
    fatal = {
        "level": "error",
        "descriptor": {"id": "ESL0999"},
        "message": {"text": "Parsing error: ',' expected."},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"{base}/web/bad.js"}}}],
    }
    log = json.loads(_sarif("ESLint", toolConfigurationNotifications=[fatal]))
    log["runs"][0]["invocations"][0]["executionSuccessful"] = False
    log["runs"][0]["artifacts"] = [
        {"location": {"uri": f"{base}/web/{name}"}} for name in ("bad.js", "ok.js")
    ]
    config = _pin(tree["repo"], "tools/eslint/eslint.config.mjs", "export default [];\n")
    _pin(tree["repo"], f"tools/eslint/{FORMATTER}", "module.exports = () => '';\n")
    arguments: dict[str, Any] = {
        "binary": "eslint",
        "source": tree["source"],
        "output": tree["output"],
        "snapshot_sha256": SNAPSHOT,
        "repository_root": tree["repo"],
        "config": config,
        "lockfile": _pin(tree["repo"], "tools/eslint/package-lock.json", "{}\n"),
        "rules": ["security/detect-child-process"],
        "timeout_seconds": 600,
        "invoke_fn": _invoke({"eslint": json.dumps(log)}),
    }
    before, _, _ = run_eslint(**arguments)
    after, _, _ = run_eslint(**arguments, sarif_reader=READER_V2)
    assert (before["status"], after["status"]) == ("partial", "partial")
    reading = _reading(after)
    assert reading["failed_files"] == ["web/bad.js"] and reading["files_known"]
    assert reading["coverage"]["evidence"] == "runs[].artifacts"
    assert (reading["coverage"]["analysed"], reading["coverage"]["failed"]) == (1, 1)


def _pipeline(tree: dict[str, Path], **extra: Any) -> PipelineResult:
    def version(binary, expected, output, tool, steps, *, working_directory, invoke_fn):
        steps[f"{tool}-version"] = {"status": "completed"}

    return run_pipeline(
        scanners=["bandit"],
        language="python",
        source=tree["source"],
        output=tree["output"],
        snapshot_sha256=SNAPSHOT,
        repository_root=tree["repo"],
        semgrep_binary="semgrep",
        codeql_binary="codeql",
        semgrep_version="1",
        codeql_version="1",
        semgrep_rules=[],
        codeql_queries=[],
        codeql_query_sha256={},
        javascript_query_pack=None,
        python_query_pack=None,
        jobs=1,
        timeout_seconds=600,
        codeql_ram_mb=2048,
        bandit={
            "version": "1.9.4",
            "config": _pin(tree["repo"], "bandit.ini", "[bandit]\n"),
            "rules": ["B602"],
        },
        invoke_fn=_invoke({"bandit": NATIVE_BANDIT}),
        tool_version_fn=version,
        **extra,
    )


def test_pipeline_passes_the_reader_to_its_steps_only_when_one_is_named(tree):
    off = _pipeline(tree)
    assert (off.status, off.steps["bandit"]["status"]) == ("completed", "completed")
    assert "sarif_run" not in off.steps["bandit"]
    on = _pipeline(tree, sarif_reader=READER_V2)
    assert (on.status, on.steps["bandit"]["status"]) == ("partial", "partial")
    assert "sarif_run" in on.steps["bandit"]


def test_member_pass_takes_the_reader_from_its_config(tree):
    config: dict[str, Any] = {
        "timeout_seconds": 600,
        "bandit": {"config": _pin(tree["repo"], "bandit.ini", "[bandit]\n"), "rules": ["B608"]},
    }
    arguments: dict[str, Any] = {
        "name": "bandit-sql-injection",
        "source": tree["source"],
        "output": tree["output"],
        "snapshot_sha256": SNAPSHOT,
        "repository_root": tree["repo"],
        "invoke_fn": _invoke({"bandit-sql-injection": NATIVE_BANDIT}),
    }
    off, _, _ = run_member_pass("bandit", config=config, **arguments)
    on, _, _ = run_member_pass("bandit", config={**config, "sarif_reader": READER_V2}, **arguments)
    assert (off["status"], on["status"]) == ("completed", "partial")
    assert "sarif_run" not in off and _reading(on)["failed_files"] == ["pkg/broken.py"]


def test_profile_loaders_refuse_an_unknown_reader():
    for reader in (None, READER_V1, READER_V2):
        profiles._check_sarif_reader({"sarif_reader": reader} if reader else {})
    with pytest.raises(profiles.ProfileError, match="Unknown SARIF reader"):
        profiles._check_sarif_reader({"sarif_reader": "sarif-reader-v3"})


def test_partial_run_files_come_from_the_named_reader(tree):
    """`analysis._unanalysed` (per-candidate G2): the policy stays, the list is the reader's."""
    located = {**SYNTAX_ERROR, "locations": SKIPPED["locations"]}
    mixed = _sarif("Semgrep OSS", toolExecutionNotifications=[located, SYNTAX_ERROR])
    (tree["output"] / "semgrep.sarif").write_text(mixed, encoding="utf-8")
    steps: dict[str, Any] = {
        "semgrep": {"status": "partial"},
        "sink-locator": {"status": "completed"},
    }
    result = PipelineResult("partial", steps, [], None, None)
    # v1 lists the one located file although another error names none.
    assert _unanalysed(result, ["semgrep"], tree["output"], []) == frozenset({"pkg/broken.py"})
    assert _unanalysed(result, ["semgrep"], tree["output"], [], READER_V1) == frozenset(
        {"pkg/broken.py"}
    )
    # v2: the list is not complete, so the files are unknown and every candidate is kept.
    assert _unanalysed(result, ["semgrep"], tree["output"], [], READER_V2) is None
    (tree["output"] / "semgrep.sarif").write_text(
        _sarif("Semgrep OSS", toolExecutionNotifications=[located]), encoding="utf-8"
    )
    assert _unanalysed(result, ["semgrep"], tree["output"], [], READER_V2) == frozenset(
        {"pkg/broken.py"}
    )
