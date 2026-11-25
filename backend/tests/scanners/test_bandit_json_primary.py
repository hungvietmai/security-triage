"""The CWE-78 Bandit pass with Bandit's JSON report (command-injection-v0.5, json-to-sarif-v1).

Through `run_pipeline`, with the Bandit process scripted at the process boundary as Bandit 1.9.4
writes `--format json`: a skipped file makes the pass partial and is named while the other alerts
are kept; a run with nothing found is complete; a crash fails the pass with Bandit's exit status and
last stderr line. The profile differs from command-injection-v0.3 only in its Bandit block.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from app.core.config import get_settings
from app.scanners.pipeline import run_pipeline
from app.scanners.process import ProcessRecord
from app.scanners.profile import load_profile
from app.scanners.provenance import digest

SNAPSHOT = "b" * 64
ISSUE = {
    "filename": "./pkg/run.py",
    "line_number": 6,
    "line_range": [6],
    "col_offset": 4,
    "end_col_offset": 27,
    "test_id": "B605",
    "test_name": "start_process_with_a_shell",
    "issue_text": "Starting a process with a shell, possible injection detected, security issue.",
    "issue_severity": "HIGH",
    "issue_confidence": "HIGH",
    "issue_cwe": {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"},
    "more_info": "https://bandit.readthedocs.io/en/1.9.4/plugins/b605_start_process_with_a_shell.html",
    "code": '5 def run(name):\n6     os.system("ls " + name)\n7 \n',
}
SKIPPED = {"filename": "./pkg/broken.py", "reason": "syntax error while parsing AST from file"}


def _bandit(report: dict[str, Any] | None, *, exit_code: int = 0, stderr: str = "") -> Any:
    def invoke(argv, cwd, output, name, timeout, env=None) -> ProcessRecord:
        command = [str(item) for item in argv]
        assert command[command.index("--format") + 1] == "json"
        target = Path(command[command.index("--output") + 1])
        target.write_text("" if report is None else json.dumps(report), encoding="utf-8")
        (output / f"{name}.stderr.log").write_text(stderr, encoding="utf-8")
        status = "completed" if exit_code == 0 else "failed"
        return {"argv": command, "status": status, "exit_code": exit_code}

    return invoke


def _run(tree: Path, invoke: Any) -> Any:
    folders = {name: tree / name for name in ("repo", "source", "output")}
    for folder in folders.values():
        folder.mkdir(exist_ok=True)
    (folders["repo"] / "bandit.ini").write_text("[bandit]\n", encoding="utf-8")
    entry = {
        "version": "1.9.4",
        "config": {"path": "bandit.ini", "sha256": digest(folders["repo"] / "bandit.ini")},
        "rules": ["B602", "B605"],
        "report": "json-to-sarif-v1",
    }

    def version(binary, expected, output, tool, steps, *, working_directory, invoke_fn):
        steps[tool + "-version"] = {"status": "completed"}

    result = run_pipeline(
        scanners=["bandit"],
        language="python",
        source=folders["source"],
        output=folders["output"],
        snapshot_sha256=SNAPSHOT,
        repository_root=folders["repo"],
        semgrep_binary="semgrep",
        codeql_binary="codeql",
        semgrep_version="1.178.0",
        codeql_version="2.27.1",
        semgrep_rules=[],
        codeql_queries=[],
        codeql_query_sha256={},
        javascript_query_pack=None,
        python_query_pack=None,
        jobs=1,
        timeout_seconds=600,
        codeql_ram_mb=2048,
        bandit=entry,
        invoke_fn=invoke,
        tool_version_fn=version,
    )
    return result, folders["output"]


def test_a_skipped_file_makes_the_pass_partial_names_the_file_and_keeps_the_alerts(tmp_path):
    report = {"errors": [SKIPPED], "results": [ISSUE], "generated_at": "2026-11-20T00:00:00Z"}
    result, output = _run(tmp_path, _bandit(report))
    step = result.steps["bandit"]
    assert (step["status"], step["raw_findings"]) == ("partial", 1)
    assert result.status == "partial"
    assert step["report"] == "json-to-sarif-v1"
    assert step["report_sha256"] == digest(output / "bandit.json")
    ((finding),) = result.findings
    assert (finding["rule_id"], finding["reported_path"]) == ("B605", "pkg/run.py")
    assert finding["reported_region"]["startColumn"] == 5
    sarif = json.loads((output / "bandit.sarif").read_text(encoding="utf-8"))
    (notice,) = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert notice["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "pkg/broken.py"
    assert notice["message"]["text"] == SKIPPED["reason"]


def test_nothing_found_is_a_complete_run(tmp_path):
    result, _ = _run(tmp_path, _bandit({"errors": [], "results": []}))
    assert (result.steps["bandit"]["status"], result.steps["bandit"]["raw_findings"]) == (
        "completed",
        0,
    )
    assert result.status == "completed" and result.findings == []


def test_a_crash_fails_the_pass_with_banditS_reason(tmp_path):
    stderr = "Traceback\nRuntimeError: boom\n"
    result, _ = _run(tmp_path, _bandit(None, exit_code=1, stderr=stderr))
    step = result.steps["bandit"]
    assert step["status"] == "failed" and result.status == "failed"
    assert (
        step["error"]
        == "Scanner produced an empty JSON file (bandit exit status 1): RuntimeError: boom"
    )


@pytest.mark.parametrize("profile_id", ["command-injection-v0.5"])
def test_the_profile_differs_from_v0_3_only_in_banditS_report(profile_id):
    settings = get_settings()
    root = settings.triage_root
    v5 = load_profile(root, settings.scan_profiles[profile_id])
    v3 = load_profile(root, settings.scan_profiles["command-injection-v0.3"])
    python5, python3 = v5.configs["python"], v3.configs["python"]
    assert {k for k in python5.keys() | python3.keys() if python5.get(k) != python3.get(k)} == {
        "bandit",
        "config_id",
        "purpose",
    }
    assert python5["bandit"] == {**python3["bandit"], "report": "json-to-sarif-v1"}
    assert v5.configs["javascript"] == v3.configs["javascript"]
