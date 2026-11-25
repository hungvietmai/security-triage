"""Which files a partial Python run did not analyse, as the per-candidate scope reads them.

`analysis._unanalysed` reads each partial detection scanner's SARIF tool execution notifications and
the sink locator's own list. A failed step, or a partial step whose log names no file (Semgrep, for
one, does not report skipped files), makes the list unknown, which keeps every candidate. The
profile command-injection-v0.6 differs from v0.5 only in the scope key.
"""

import json
from pathlib import Path

from app.core.config import get_settings
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import load_profile
from app.workflows.scans.analysis import PER_CANDIDATE, _unanalysed


def _sarif(path: Path, files: list[str]) -> None:
    notes = [
        {
            "level": "error",
            "message": {"text": "syntax error while parsing AST from file"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": name}}}],
        }
        for name in files
    ]
    invocation = {"executionSuccessful": True, "toolExecutionNotifications": notes}
    run = {"tool": {"driver": {"name": "x"}}, "results": [], "invocations": [invocation]}
    path.write_text(json.dumps({"version": "2.1.0", "runs": [run]}), encoding="utf-8")


def _result(semgrep: str, codeql: str, bandit: str, locator: str) -> PipelineResult:
    statuses = {"semgrep": semgrep, "codeql": codeql, "bandit": bandit, "sink-locator": locator}
    return PipelineResult(
        status="partial",
        steps={name: {"status": status} for name, status in statuses.items()},
        findings=[],
        codeql_query_files=None,
        codeql_pack_manifest=None,
    )


SCANNERS = ["semgrep", "codeql", "bandit"]


def test_the_named_files_of_every_partial_step_and_the_locator(tmp_path):
    _sarif(tmp_path / "bandit.sarif", ["pkg/broken.py"])
    _sarif(tmp_path / "codeql.sarif", ["./pkg/broken.py", "pkg/py2.py"])
    result = _result("completed", "partial", "partial", "partial")
    assert _unanalysed(result, SCANNERS, tmp_path, ["pkg/broken.py", "pkg/py2.py"]) == frozenset(
        {"pkg/broken.py", "pkg/py2.py"}
    )


def test_a_partial_step_that_names_no_file_or_a_failed_step_is_unknown(tmp_path):
    _sarif(tmp_path / "bandit.sarif", ["pkg/broken.py"])
    _sarif(tmp_path / "semgrep.sarif", [])
    partial_semgrep = _result("partial", "completed", "partial", "partial")
    assert _unanalysed(partial_semgrep, SCANNERS, tmp_path, ["pkg/broken.py"]) is None
    failed = _result("completed", "failed", "partial", "partial")
    assert _unanalysed(failed, SCANNERS, tmp_path, ["pkg/broken.py"]) is None


def test_a_partial_locator_without_its_file_list_is_unknown(tmp_path):
    result = _result("completed", "completed", "completed", "partial")
    assert _unanalysed(result, SCANNERS, tmp_path, None) is None
    assert _unanalysed(result, SCANNERS, tmp_path, ["a.py"]) == frozenset({"a.py"})


def test_v0_6_differs_from_v0_5_only_in_the_partial_run_scope():
    settings = get_settings()
    root = settings.triage_root
    v6 = load_profile(root, settings.scan_profiles["command-injection-v0.6"])
    v5 = load_profile(root, settings.scan_profiles["command-injection-v0.5"])
    python6, python5 = v6.configs["python"], v5.configs["python"]
    assert {k for k in python6.keys() | python5.keys() if python6.get(k) != python5.get(k)} == {
        "adjudication",
        "config_id",
        "purpose",
    }
    assert python6["adjudication"] == {**python5["adjudication"], "partial_runs": PER_CANDIDATE}
    assert v6.configs["javascript"] == v5.configs["javascript"]
