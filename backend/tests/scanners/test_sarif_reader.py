"""SARIF reader v2: every notification form of the stored logs, on synthetic SARIF.

The forms are those of `artifacts/post-h7-improvement/K-SARIF/INVENTORY.md` (CodeQL 2.27.1,
Semgrep 1.178.0, Bandit 1.9.4, ESLint 10.15.0 with the SARIF formatter), written here by hand
in the shapes the tools write. Forms that no stored log holds are marked "synthetic only".
"""

import json
from pathlib import Path
from typing import Any

import pytest

from app.scanners import sarif_reader
from app.scanners.sarif import sarif_findings, unanalysed_files
from app.scanners.sarif_reader import READER_V1, READER_V2, read_run

SNAPSHOT = "a" * 64


def _location(uri: str, **artifact: Any) -> dict[str, Any]:
    return {"physicalLocation": {"artifactLocation": {"uri": uri, **artifact}}}


def _note(
    descriptor: str | None = None,
    level: str | None = None,
    text: str = "",
    uri: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    note: dict[str, Any] = {"message": {"text": text}, **extra}
    if descriptor is not None:
        note["descriptor"] = {"id": descriptor}
    if level is not None:
        note["level"] = level
    if uri is not None:
        note["locations"] = [_location(uri)]
    return note


def _log(
    tool: str,
    *,
    execution: list[dict[str, Any]] | None = None,
    configuration: list[dict[str, Any]] | None = None,
    successful: bool | None = True,
    invocation: bool = True,
    results: bool = True,
    **run: Any,
) -> dict[str, Any]:
    body: dict[str, Any] = {"tool": {"driver": {"name": tool, "rules": []}}, **run}
    if invocation:
        entry: dict[str, Any] = {}
        if successful is not None:
            entry["executionSuccessful"] = successful
        if execution is not None:
            entry["toolExecutionNotifications"] = execution
        if configuration is not None:
            entry["toolConfigurationNotifications"] = configuration
        body["invocations"] = [entry]
    if results:
        body["results"] = []
    return {"version": "2.1.0", "runs": [body]}


def _v1(tmp_path: Path, log: dict[str, Any]) -> tuple[bool, list[str]]:
    path = tmp_path / "step.sarif"
    path.write_text(json.dumps(log), encoding="utf-8")
    return sarif_findings(path, "tool", SNAPSHOT)[1], unanalysed_files(path.read_bytes())


def _classes(log: dict[str, Any]) -> set[str]:
    """The class each notification form of the log was given."""
    return {key.split("|")[3] for key in read_run(log).record["notifications"]}


CODEQL_OPERATIONAL = [
    _note("cli/build-mode", "none"),
    _note("cli/file-coverage-baseline", "none"),
    _note("cli/platform", "none"),
    _note("py/extractor/summary", "note", "Internal telemetry for the Python extractor."),
    _note("py/extractor/parser-statistics", "note", "Internal parser telemetry."),
]
CODEQL_EXPECTED = [
    _note("py/baseline/expected-extracted-files", "none", uri="pkg/app.py"),
    _note("py/baseline/expected-extracted-files", "none", uri="pkg/old.py"),
]
PARSE_ERROR_PY = _note(
    "py/diagnostics/syntax-error",
    None,
    "A parse error occurred while processing `pkg/old.py`, and as a result this file could "
    "not be analyzed.",
    uri="pkg/old.py",
)
PARSE_ERROR_JS = _note("js/parse-error", None, "A parse error occurred: `x`.", uri="web/a.js")
PARSE_ERROR_JS_OUTSIDE = _note(
    "js/parse-error",
    None,
    "A parse error occurred: `'>' expected.`. The affected file is not located within the code "
    "being analyzed.",
)


def test_codeql_telemetry_and_the_baseline_leave_the_run_complete_and_prove_no_file(tmp_path):
    log = _log("CodeQL", execution=CODEQL_OPERATIONAL + CODEQL_EXPECTED)
    reading = read_run(log)
    assert reading.complete and _v1(tmp_path, log) == (True, [])
    assert _classes(log) == {"operational", "coverage_expected"}
    # The baseline names the files CodeQL expected to extract: no evidence that it did.
    assert reading.coverage.evidence is None
    assert reading.coverage.expected == {"pkg/app.py", "pkg/old.py"}
    assert reading.coverage.state("pkg/app.py") == "unknown"
    assert reading.record["coverage"] == {
        "evidence": None,
        "analysed": 0,
        "failed": 0,
        "expected": 2,
        "expected_unknown": 2,
    }


def test_codeql_extracted_files_diagnostic_is_the_positive_evidence():
    extracted = _note("js/diagnostics/successfully-extracted-files", "none", uri="web/a.js")
    expected = [
        _note("js/baseline/expected-extracted-files", "none", uri=uri)
        for uri in ("web/a.js", "web/b.js")
    ]
    reading = read_run(_log("CodeQL", execution=[*expected, extracted]))
    assert reading.complete
    assert reading.coverage.evidence == (
        "toolExecutionNotifications of js/diagnostics/successfully-extracted-files"
    )
    assert reading.coverage.state("web/a.js") == "analysed"
    # Expected, no error, no evidence: unknown, never analysed.
    assert reading.coverage.state("web/b.js") == "unknown"


@pytest.mark.parametrize(
    ("error", "path"), [(PARSE_ERROR_PY, "pkg/old.py"), (PARSE_ERROR_JS, "web/a.js")]
)
def test_codeql_located_parse_error_fails_that_file_and_only_that_file(tmp_path, error, path):
    log = _log("CodeQL", execution=CODEQL_OPERATIONAL + CODEQL_EXPECTED + [error])
    reading = read_run(log)
    # The level is absent; the descriptor states none, so it is a warning (SARIF 3.58.6).
    assert reading.record["errors"][0]["level"] == "warning"
    assert reading.record["errors"][0]["level_from"] == "default"
    assert reading.record["errors"][0]["about"] == "file_parse_error"
    assert not reading.complete and reading.record["incomplete"] == ["analysis_error"]
    assert reading.unanalysed_files == [path] == _v1(tmp_path, log)[1]
    assert reading.coverage.state(path) == "failed"
    # A file the error does not name is not thereby analysed.
    assert reading.coverage.state("pkg/app.py") == "unknown"


def test_codeql_parse_error_outside_the_source_is_kept_and_fails_no_file(tmp_path):
    log = _log("CodeQL", execution=CODEQL_OPERATIONAL + [PARSE_ERROR_JS_OUTSIDE])
    reading = read_run(log)
    assert not reading.complete and _v1(tmp_path, log) == (False, [])
    assert reading.record["errors_without_location"] == 1
    assert reading.record["failed_files"] == [] and reading.unanalysed_files == []
    assert not reading.record["files_known"]
    assert reading.record["errors"][0]["message"].endswith("the code being analyzed.")


def test_located_and_unlocated_errors_together_name_no_file(tmp_path):
    """Synthetic only. v1 lists the located file, and a caller takes every other for analysed."""
    log = _log("CodeQL", execution=[PARSE_ERROR_JS, PARSE_ERROR_JS_OUTSIDE])
    reading = read_run(log)
    assert _v1(tmp_path, log) == (False, ["web/a.js"])
    assert reading.record["failed_files"] == ["web/a.js"]
    assert reading.unanalysed_files == []
    assert reading.coverage.state("web/a.js") == "failed"


SEMGREP_FORMS = [
    (
        "Syntax error",
        "Syntax error at line web/broken.js:1:\n `function broken( {` was unexpected",
        "web/broken.js",
    ),
    (
        "Lexical error",
        "Lexical error at line extras/site_27.py:7:\n unrecognized symbols: !",
        "extras/site_27.py",
    ),
    (
        "Other syntax error",
        "Other syntax error at line tests/__init__.py:1:\n Invalid_argument",
        "tests/__init__.py",
    ),
    (
        "Timeout",
        "Timeout when running rules.st-sqlx-dynamic-local on lib/core/replica.py:\n ",
        "lib/core/replica.py",
    ),
]


@pytest.mark.parametrize(("descriptor", "text", "path"), SEMGREP_FORMS)
def test_semgrep_warning_without_location_is_an_analysis_error_of_unknown_file(
    tmp_path, descriptor, text, path
):
    log = _log("Semgrep OSS", execution=[_note(descriptor, "warning", text)])
    reading = read_run(log)
    # Still incomplete, as v1 says: the warning is a file Semgrep did not fully analyse.
    assert not reading.complete and _v1(tmp_path, log) == (False, [])
    error = reading.record["errors"][0]
    assert (error["descriptor"], error["level"], error["paths"]) == (descriptor, "warning", [])
    # The path is in the message only: recorded, never a tie to the file.
    assert error["message_path"] == path and reading.record["message_paths"] == [path]
    assert reading.record["failed_files"] == [] and reading.unanalysed_files == []
    assert reading.coverage.state(path) == "unknown"
    # Semgrep's SARIF lists no scanned file: nothing is ever known to be analysed.
    assert reading.coverage.evidence is None and not reading.coverage.analysed


def test_semgrep_clean_run_is_complete_and_still_proves_no_file():
    reading = read_run(_log("Semgrep OSS", execution=[]))
    assert reading.complete and reading.coverage.state("pkg/app.py") == "unknown"


def test_semgrep_error_level_notification_is_an_incomplete_run(tmp_path):
    """Synthetic only: no stored Semgrep log holds an error-level notification."""
    log = _log("Semgrep OSS", execution=[_note("Rule parse error", "error", "Invalid rule")])
    assert not read_run(log).complete and _v1(tmp_path, log)[0] is False


BANDIT_SKIPPED = _note(
    None, "error", "syntax error while parsing AST from file", uri="pkg/broken.py"
)
BANDIT_METRICS = {
    "metrics": {"./pkg/app.py": {"loc": 3}, "./pkg/broken.py": {"loc": 0}, "_totals": {}}
}


def test_bandit_skipped_file_as_execution_notification_names_the_file(tmp_path):
    log = _log("Bandit", execution=[BANDIT_SKIPPED], properties=BANDIT_METRICS)
    reading = read_run(log)
    assert not reading.complete and reading.unanalysed_files == ["pkg/broken.py"]
    assert _v1(tmp_path, log) == (False, ["pkg/broken.py"])
    assert reading.coverage.evidence == "runs[].properties.metrics"
    # In the metrics and named by no notification: Bandit visited it to the end.
    assert reading.coverage.state("pkg/app.py") == "analysed"
    # A skipped file has a metrics entry too; the notification decides.
    assert reading.coverage.state("pkg/broken.py") == "failed"
    assert reading.coverage.state("pkg/never_listed.py") == "unknown"


def test_bandit_skipped_file_as_configuration_notification_is_no_longer_a_complete_run(tmp_path):
    """Bandit's own SARIF formatter: v1 does not read the array and calls the run complete."""
    log = _log("Bandit", configuration=[BANDIT_SKIPPED], properties=BANDIT_METRICS)
    reading = read_run(log)
    assert _v1(tmp_path, log) == (True, [])
    assert not reading.complete and reading.unanalysed_files == ["pkg/broken.py"]
    assert reading.record["errors"][0]["notification"] == "configuration"
    assert reading.coverage.state("pkg/broken.py") == "failed"


def _eslint_log(
    source: Path, *, configuration: list[dict[str, Any]] | None, successful: bool | None
) -> dict[str, Any]:
    base = source.resolve().as_uri()
    artifacts = [{"location": {"uri": f"{base}/{name}"}} for name in ("web/a.js", "web/b%20c.js")]
    return _log(
        "ESLint",
        configuration=configuration,
        successful=successful,
        invocation=configuration is not None,
        artifacts=artifacts,
    )


def test_eslint_without_invocations_is_complete_and_its_artifacts_are_the_linted_files(tmp_path):
    log = _eslint_log(tmp_path, configuration=None, successful=None)
    reading = read_run(log, source_root=tmp_path)
    assert reading.complete and reading.record["execution_successful"] == [None]
    assert reading.coverage.evidence == "runs[].artifacts"
    assert reading.coverage.state("web/a.js") == "analysed"
    assert reading.coverage.state("web/b c.js") == "analysed"
    # Without the scan's source root an absolute URI is not a file of the scan.
    assert read_run(log).coverage.state("web/a.js") == "unknown"


def test_eslint_directive_notice_is_operational(tmp_path):
    base = tmp_path.resolve().as_uri()
    notice = _note(
        "ESL0999",
        "warning",
        "'// eslint-disable-next-line camelcase' has no effect because you have 'noInlineConfig' "
        "setting in your config.",
        uri=f"{base}/web/a.js",
    )
    log = _eslint_log(tmp_path, configuration=[notice], successful=True)
    reading = read_run(log, source_root=tmp_path)
    assert reading.complete and _classes(log) == {"operational"}
    assert reading.coverage.state("web/a.js") == "analysed"


def test_eslint_parse_error_fails_its_file_when_the_source_root_is_known(tmp_path):
    base = tmp_path.resolve().as_uri()
    fatal = _note("ESL0999", "error", "Parsing error: ',' expected.", uri=f"{base}/web/b%20c.js")
    log = _eslint_log(tmp_path, configuration=[fatal], successful=False)
    # v1: incomplete by executionSuccessful alone, naming nothing.
    assert _v1(tmp_path, log) == (False, [])
    reading = read_run(log, source_root=tmp_path)
    assert reading.record["incomplete"] == ["analysis_error", "execution_unsuccessful"]
    # The formatter sets executionSuccessful from that notification: the failure is the file's.
    assert reading.unanalysed_files == ["web/b c.js"]
    assert reading.coverage.state("web/b c.js") == "failed"
    assert reading.coverage.state("web/a.js") == "analysed"
    # Source root unknown: the error is kept, the file is not one of the scan, nothing is named.
    blind = read_run(log)
    assert not blind.complete and blind.unanalysed_files == []
    assert blind.record["locations_outside_source"] == 1
    assert blind.coverage.state("web/a.js") == "unknown"


def test_a_run_without_results_or_an_unsuccessful_run_is_incomplete_as_a_whole(tmp_path):
    """Synthetic only (ESLint is the one tool whose stored logs say `false`)."""
    missing = _log("Semgrep OSS", execution=[], results=False)
    assert read_run(missing).record["incomplete"] == ["results_missing"]
    assert _v1(tmp_path, missing)[0] is False
    failed = _log("Bandit", execution=[BANDIT_SKIPPED], successful=False, properties=BANDIT_METRICS)
    reading = read_run(failed)
    assert reading.record["incomplete"] == ["analysis_error", "execution_unsuccessful"]
    # The run failed as a whole: the located file is failed, no list is complete, nothing analysed.
    assert reading.unanalysed_files == []
    assert reading.coverage.state("pkg/broken.py") == "failed"
    assert reading.coverage.state("pkg/app.py") == "unknown"


def test_level_comes_from_the_override_then_the_descriptor_then_warning():
    """Synthetic only: SARIF 2.1.0 section 3.58.6; no stored log uses an override or a default."""
    log = _log("Other", execution=[{"message": {"text": "progress"}, "descriptor": {"index": 0}}])
    run = log["runs"][0]
    assert read_run(log).record["errors"][0]["level_from"] == "default"
    run["tool"]["driver"]["notifications"] = [
        {"id": "tool/progress", "defaultConfiguration": {"level": "note"}}
    ]
    reading = read_run(log)
    assert reading.complete and _classes(log) == {"operational"}
    assert list(reading.record["notifications"]) == ["execution|note|tool/progress|operational|-"]
    run["invocations"][0]["notificationConfigurationOverrides"] = [
        {"descriptor": {"id": "tool/progress"}, "configuration": {"level": "error"}}
    ]
    assert not read_run(log).complete
    run["invocations"][0]["toolExecutionNotifications"][0]["level"] = "loud"
    assert read_run(log).record["errors"][0]["level_from"] == "invalid"


def test_unknown_tool_notifications_are_read_by_level_in_both_arrays(tmp_path):
    """Synthetic only: an operational warning cannot be told from an error without its tool."""
    log = _log("Other", configuration=[_note("X1", "warning", "deprecated option")])
    assert _v1(tmp_path, log) == (True, [])
    assert not read_run(log).complete
    assert read_run(_log("Other", configuration=[_note("X1", "note", "fyi")])).complete


def test_errors_beyond_the_limit_are_counted_not_dropped():
    notes = [
        _note("Syntax error", "warning", f"Syntax error at line f{n}.py:1:") for n in range(520)
    ]
    record = read_run(_log("Semgrep OSS", execution=notes)).record
    assert len(record["errors"]) == 500 and record["errors_not_listed"] == 20
    assert record["errors_without_location"] == 520 and len(record["message_paths"]) == 520


def test_malformed_logs_are_refused_and_name_no_file():
    log = _log("Bandit", configuration=[])
    log["runs"][0]["invocations"][0]["toolConfigurationNotifications"] = ["broken"]
    with pytest.raises(ValueError, match="toolConfigurationNotifications"):
        read_run(log)
    raw = json.dumps(log).encode()
    assert sarif_reader.unanalysed_files(raw, reader=READER_V2) == []
    assert sarif_reader.unanalysed_files(b"not json", reader=READER_V2) == []
    with pytest.raises(ValueError, match="Invalid SARIF 2.1.0"):
        read_run({"version": "2.0.0", "runs": []})


@pytest.mark.parametrize("level", [["error"], {"level": "note"}, 3])
def test_a_level_that_is_not_a_string_is_a_warning_not_a_crash(tmp_path, level):
    """Synthetic only. v1 reads such a level as a warning too."""
    note = {"message": {"text": "odd"}, "level": level, "descriptor": {"id": "X1"}}
    log = _log("Semgrep OSS", execution=[note])
    log["runs"][0]["tool"]["driver"]["notifications"] = [
        {"id": "X1", "defaultConfiguration": {"level": ["note"]}}
    ]
    log["runs"][0]["invocations"][0]["notificationConfigurationOverrides"] = [
        {"descriptor": {"id": "X1"}, "configuration": {"level": {"a": 1}}}
    ]
    reading = read_run(log)
    path = tmp_path / "step.sarif"
    path.write_text(json.dumps(log), encoding="utf-8")
    # (`sarif.unanalysed_files` raises TypeError on a list or an object here; v2 does not.)
    assert not reading.complete and sarif_findings(path, "tool", SNAPSHOT)[1] is False
    assert reading.record["errors"][0]["level_from"] == "invalid"
    del note["level"]
    assert read_run(log).record["errors"][0]["level_from"] == "default"
    assert sarif_reader.unanalysed_files(json.dumps(log).encode(), reader=READER_V2) == []


def test_opengrep_warning_without_text_or_location_keeps_the_run_incomplete(tmp_path):
    """The comparator's form (Opengrep 2.1.0): descriptor `SemgrepWarning`, empty message."""
    log = _log("Opengrep", execution=[_note("SemgrepWarning", "warning", "SemgrepWarning:")])
    reading = read_run(log)
    assert not reading.complete and _v1(tmp_path, log) == (False, [])
    assert reading.record["tools"][0]["read_as"] == "other"
    assert reading.record["errors"][0]["about"] == "unspecified"
    assert reading.record["message_paths"] == [] and reading.unanalysed_files == []


def test_eslint_non_fatal_message_of_another_kind_does_not_show_its_file_linted(tmp_path):
    """Synthetic only: the adapter runs ESLint with `--no-warn-ignored`."""
    base = tmp_path.resolve().as_uri()
    ignored = _note(
        "ESL0999",
        "warning",
        "File ignored because of a matching ignore pattern.",
        uri=f"{base}/web/a.js",
    )
    log = _eslint_log(tmp_path, configuration=[ignored], successful=True)
    reading = read_run(log, source_root=tmp_path)
    # Not an analysis error (the run is complete), and no evidence that the file was linted.
    assert reading.complete
    assert reading.coverage.state("web/a.js") == "unknown"
    assert reading.coverage.state("web/b c.js") == "analysed"


@pytest.mark.parametrize("reader", [None, READER_V1])
def test_without_the_key_the_step_and_the_named_files_are_v1s(tmp_path, reader):
    log = _log(
        "Bandit", configuration=[BANDIT_SKIPPED], execution=[PARSE_ERROR_JS, PARSE_ERROR_JS_OUTSIDE]
    )
    path = tmp_path / "bandit.sarif"
    path.write_text(json.dumps(log), encoding="utf-8")
    record: dict[str, Any] = {"status": "completed"}
    for complete in (True, False):
        assert sarif_reader.step_complete(path, record, complete, reader=reader) is complete
    assert record == {"status": "completed"}
    raw = path.read_bytes()
    assert (
        sarif_reader.unanalysed_files(raw, reader=reader) == unanalysed_files(raw) == ["web/a.js"]
    )
    assert sarif_reader.reader_kwargs({"sarif_reader": reader} if reader else {}) == (
        {"sarif_reader": reader} if reader else {}
    )


def test_v2_keeps_its_reading_in_the_step_record_and_an_unknown_reader_is_refused(tmp_path):
    path = tmp_path / "bandit.sarif"
    path.write_text(json.dumps(_log("Bandit", configuration=[BANDIT_SKIPPED])), encoding="utf-8")
    record: dict[str, Any] = {"status": "completed"}
    assert sarif_reader.step_complete(path, record, True, reader=READER_V2) is False
    assert record["sarif_run"]["reader"] == READER_V2
    assert record["sarif_run"]["classes"] == sarif_reader.CLASS_TABLE
    assert record["sarif_run"]["failed_files"] == ["pkg/broken.py"]
    json.dumps(record)
    with pytest.raises(ValueError, match="Unknown SARIF reader"):
        sarif_reader.step_complete(path, record, True, reader="sarif-reader-v9")
    with pytest.raises(ValueError, match="Unknown SARIF reader"):
        sarif_reader.reader_kwargs({"sarif_reader": "newest"})


def _semgrep_timeouts(*pairs: tuple[str, str]) -> dict[str, Any]:
    """Semgrep 1.178.0 as stored: one `Timeout` warning per rule and file, never located."""
    return _log(
        "Semgrep OSS",
        execution=[
            _note("Timeout", "warning", f"Timeout when running {rule} on {path}:\n ")
            for rule, path in pairs
        ],
    )


def test_semgrep_file_with_as_many_timeouts_as_the_skip_threshold_is_failed_not_unknown(tmp_path):
    """Semgrep skips a file after three rule timeouts and writes nothing about the skip.

    The shape of 40 files in stored logs (three `Timeout` notifications, three rules, no result
    in the file). The file is failed in the coverage record; the run and the files
    `unanalysed_files` names stay what they were (message text names no file there).
    """
    log = _semgrep_timeouts(
        ("rules.a-tainted", "app/options.py"),
        ("rules.b-tainted", "app/options.py"),
        ("rules.c-tainted", "./app/options.py"),
        ("rules.a-tainted", "app/other.py"),
        ("rules.b-tainted", "app/other.py"),
    )
    reading = read_run(log)
    assert _v1(tmp_path, log) == (False, [])
    assert (reading.complete, reading.unanalysed_files) == (False, [])
    assert reading.coverage.state("app/options.py") == "failed"
    assert reading.coverage.state("app\\options.py") == "failed"
    # Two timeouts: two rules did not finish there, the file was not skipped, nothing proves more.
    assert reading.coverage.state("app/other.py") == "unknown"
    assert reading.coverage.state("app/clean.py") == "unknown"
    assert reading.coverage.skipped == frozenset({"app/options.py"})
    # Rule level: the rules that timed out failed there; no other rule is shown to have run.
    assert reading.coverage.rules_failed("app/other.py") == {"rules.a-tainted", "rules.b-tainted"}
    assert reading.coverage.rule_state("app/other.py", "rules.a-tainted") == "failed"
    assert reading.coverage.rule_state("app/other.py", "rules.c-tainted") == "unknown"
    assert reading.coverage.rule_state("app/options.py", "rules.c-tainted") == "failed"
    assert reading.coverage.rule_state("app/options.py", "rules.d-search") == "unknown"
    assert reading.coverage.rules_failed("app/clean.py") == frozenset()
    assert reading.coverage.rule_state("app/clean.py", "rules.a-tainted") == "unknown"
    assert reading.coverage.failed == frozenset()
    record = reading.record
    assert (record["failed_files"], record["files_known"]) == ([], False)
    assert record["errors_without_location"] == 5
    assert record["coverage"]["skipped"] == 1
    assert record["semgrep_timeouts"] == {
        "rule": "semgrep-timeout-skip-v1",
        "threshold": 3,
        "files": {
            "app/options.py": ["rules.a-tainted", "rules.b-tainted", "rules.c-tainted"],
            "app/other.py": ["rules.a-tainted", "rules.b-tainted"],
        },
        "files_at_threshold": ["app/options.py"],
        "not_attributed": 0,
    }


def test_semgrep_skip_threshold_is_a_parameter_and_zero_means_no_skip():
    log = _semgrep_timeouts(("r.a", "a.py"), ("r.b", "a.py"))
    assert read_run(log).coverage.state("a.py") == "unknown"
    lower = read_run(log, semgrep_timeout_threshold=2)
    assert lower.coverage.state("a.py") == "failed"
    assert lower.record["semgrep_timeouts"]["threshold"] == 2
    unlimited = read_run(log, semgrep_timeout_threshold=0)
    assert unlimited.coverage.state("a.py") == "unknown"
    assert unlimited.record["semgrep_timeouts"]["files_at_threshold"] == []
    with pytest.raises(ValueError, match="threshold"):
        read_run(log, semgrep_timeout_threshold=-1)


def test_semgrep_skip_threshold_of_a_step_comes_from_its_own_command_line(tmp_path):
    path = tmp_path / "semgrep.sarif"
    path.write_text(
        json.dumps(_semgrep_timeouts(("r.a", "a.py"), ("r.b", "a.py"))), encoding="utf-8"
    )
    default: dict[str, Any] = {"argv": ["semgrep", "scan", "--sarif"]}
    assert sarif_reader.step_complete(path, default, True, reader=READER_V2) is False
    assert default["sarif_run"]["semgrep_timeouts"]["files_at_threshold"] == []
    for argv in (["semgrep", "--timeout-threshold", "2"], ["semgrep", "--timeout-threshold=2"]):
        record: dict[str, Any] = {"argv": argv}
        sarif_reader.step_complete(path, record, True, reader=READER_V2)
        assert record["sarif_run"]["semgrep_timeouts"]["files_at_threshold"] == ["a.py"]


def test_semgrep_timeout_whose_file_cannot_be_told_is_counted_and_fails_no_file(tmp_path):
    """Synthetic only: an absolute path outside the source, and a message of another shape."""
    inside = tmp_path / "source"
    inside.mkdir()
    log = _log(
        "Semgrep OSS",
        execution=[
            *(
                _note("Timeout", "warning", f"Timeout when running r.{n} on /elsewhere/a.py:")
                for n in "abc"
            ),
            *(
                _note("Timeout", "warning", f"Timeout when running r.{n} on {inside / 'b.py'}:")
                for n in "abc"
            ),
            _note("Timeout", "warning", "Timeout"),
        ],
    )
    reading = read_run(log, source_root=inside)
    assert reading.record["semgrep_timeouts"]["not_attributed"] == 4
    assert reading.record["semgrep_timeouts"]["files_at_threshold"] == ["b.py"]
    assert (reading.coverage.state("b.py"), reading.coverage.state("a.py")) == ("failed", "unknown")
    assert read_run(log).record["semgrep_timeouts"]["not_attributed"] == 7


def test_only_semgrep_logs_carry_the_timeout_record():
    assert "semgrep_timeouts" not in read_run(_log("CodeQL")).record
    assert read_run(_log("Semgrep OSS")).record["semgrep_timeouts"]["files"] == {}


def test_rule_state_of_a_tool_with_file_evidence_follows_the_file():
    """Bandit visits a file with every test: the file's state is each rule's state."""
    log = _log(
        "Bandit",
        execution=[
            _note(None, "error", "syntax error while parsing AST from file", "pkg/broken.py")
        ],
        properties={"metrics": {"_totals": {}, "pkg/broken.py": {}, "pkg/ok.py": {}}},
    )
    coverage = read_run(log).coverage
    assert coverage.rule_state("pkg/ok.py", "B602") == "analysed"
    assert coverage.rule_state("pkg/broken.py", "B602") == "failed"
    assert coverage.rule_state("pkg/absent.py", "B602") == "unknown"
    assert coverage.rules_failed("pkg/broken.py") == frozenset()
