"""SARIF run records: what a tool's log says about its own run, each statement read as what it is.

`app.scanners.sarif.sarif_findings` (reader v1, the default and unchanged) answers one question
with one bit: any tool *execution* notification whose level is not `none` or `note`, an
unsuccessful invocation or a run without `results` makes the step incomplete; tool
*configuration* notifications are not read, a notification without `level` counts as a warning
whatever its descriptor says, and nothing of what was read is kept. `sarif.unanalysed_files`
lists the files such notifications locate, also when other notifications of the same log locate
none.

Reader v2 (`sarif-reader-v2`, selected by the optional language-config key `"sarif_reader"`)
reads the same logs and changes no result: findings still come from `sarif_findings`. It reads
the invocation as SARIF 2.1.0 defines it and keeps a record of the run:

- both notification arrays are read (sections 3.20.21 and 3.20.22: an `error` notification in
  either means the run failed);
- a notification's level is its own, else the configured override, else its descriptor's default,
  else `warning` (section 3.58.6);
- every notification gets one class, by tool, descriptor and level (`CLASS_TABLE`): operational
  (telemetry, progress, a notice that did not stop the analysis of anything), file coverage
  (a file the tool expected to read, or a file it says it read), or an analysis error;
- an analysis error is tied to a file only by a structured `locations` entry. An error without
  one is kept in the record with its descriptor, level and message; it fails no particular file,
  and it is not ignored: the run is incomplete and the files it concerns are unknown. A path that
  only the message text names is recorded apart (`message_path`) and decides nothing;
- file coverage has three states (`FileCoverage.state`): `analysed` needs positive evidence from
  the tool, `failed` needs an error located in that file, everything else is `unknown`. A file no
  error names is never thereby analysed.

Positive evidence, per tool (inventory: artifacts/post-h7-improvement/K-SARIF/INVENTORY.md):

- Bandit 1.9.4 (its SARIF formatter and `bandit_report.sarif_from_bandit_json`):
  `runs[].properties.metrics` has a key per file Bandit opened; a file there that no notification
  names was visited to the end (`bandit/core/manager.py`: a file is skipped only by an exception,
  and every skipped file is reported).
- ESLint with `@microsoft/eslint-formatter-sarif`: `runs[].artifacts` lists every file ESLint
  returned a result for; a file there without an `error` notification, and without a non-fatal
  message other than the inline-directive notice, was linted.
- CodeQL 2.27.1: only notifications of `<language>/diagnostics/successfully-extracted-files`
  (written when the diagnostic queries run; the pipeline's passes run pinned queries only, so their
  logs carry none). `<language>/baseline/expected-extracted-files` names the files CodeQL
  expected to extract and `runs[].artifacts` the files the log refers to: neither says a file was
  analysed.
- Semgrep 1.178.0: none. Its SARIF has no list of scanned files and never locates a notification;
  the path of a parse error or a timeout is in the message text only. Semgrep also skips a file
  for its remaining rules once `--timeout-threshold` rules (default 3) have timed out on it, and
  writes nothing about the skip: the log holds one `Timeout` notification per rule and file. A
  file whose timeouts reach the threshold is therefore `failed` in the coverage record
  (`FileCoverage.skipped`, `SEMGREP_SKIP_RULE`); a file with fewer timeouts, like every other file
  of a Semgrep log, is `unknown`. These names come from message text: they never enter the list
  of files `unanalysed_files` gives, and they change no run's state.

Nothing here decides what a pipeline does with an incomplete run; that stays where it was.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Mapping, MutableMapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal, cast
from urllib.parse import unquote

from app.scanners import sarif as reader_v1

READER_V1: Final = "sarif-reader-v1"
READER_V2: Final = "sarif-reader-v2"
# The optional language-config key and its values; a config without the key is read by v1.
CONFIG_KEY: Final = "sarif_reader"
READERS: Final = frozenset({READER_V1, READER_V2})
CLASS_TABLE: Final = "sarif-notification-classes-v1"
# Error notifications kept one by one in a step's record; the rest are counted.
MAX_ERRORS_KEPT: Final = 500
# Semgrep stops analysing a file once this many rules have timed out on it: `--timeout-threshold`,
# "Maximum number of rules that can time out on a file before the file is skipped. If set to 0
# will not have limit. Defaults to 3." (CLI reference; Semgrep 1.178.0). The product's adapters
# pass no `--timeout-threshold`, so the default applies; `step_complete` reads another value from
# the step's own argv, and a caller of `read_run` gives it as `semgrep_timeout_threshold`. The log
# never says that a file was skipped: it holds one `Timeout` notification per rule and file, with
# the path in the message text only, so the skip is read from their number (`SEMGREP_SKIP_RULE`).
SEMGREP_SKIP_RULE: Final = "semgrep-timeout-skip-v1"
SEMGREP_TIMEOUT_THRESHOLD: Final = 3

CoverageState = Literal["analysed", "failed", "unknown"]

_LEVELS: Final = frozenset({"none", "note", "warning", "error"})
_ARRAYS: Final = (
    ("toolExecutionNotifications", "execution"),
    ("toolConfigurationNotifications", "configuration"),
)
_TOOLS: Final = {
    "codeql": "codeql",
    "semgrep oss": "semgrep",
    "semgrep": "semgrep",
    "bandit": "bandit",
    "eslint": "eslint",
}
_CODEQL_EXPECTED: Final = re.compile(r"^[a-z]+/baseline/expected-extracted-files$")
_CODEQL_EXTRACTED: Final = re.compile(r"^[a-z]+/diagnostics/successfully-extracted-files$")
# What the descriptor of an analysis error is about; the class itself comes from the level.
_ERROR_DETAILS: Final = {
    ("codeql", "js/parse-error"): "file_parse_error",
    ("codeql", "py/diagnostics/syntax-error"): "file_parse_error",
    ("semgrep", "Syntax error"): "file_parse_error",
    ("semgrep", "Lexical error"): "file_parse_error",
    ("semgrep", "Other syntax error"): "file_parse_error",
    ("semgrep", "Timeout"): "rule_timeout_on_file",
    ("eslint", "ESL0999"): "file_fatal_error",
}
# Semgrep writes the path of an error into its message only. Read for the record, never as a tie.
_SEMGREP_PARSE_MESSAGE: Final = re.compile(
    r"^(?:Syntax error|Lexical error|Other syntax error) at line (?P<path>.+):\d+:\s*$"
)
_SEMGREP_TIMEOUT_MESSAGE: Final = re.compile(
    r"^Timeout when running (?P<rule>\S+) on (?P<path>.+):\s*$"
)
_ABSOLUTE_URI: Final = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*:|/)")
_ESLINT_DIRECTIVE_NOTICE: Final = (
    "has no effect because you have 'noInlineConfig' setting in your config."
)


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _dicts(value: object, field: str) -> list[dict[str, Any]]:
    """As `sarif._objects`: a malformed array must not read as an empty, successful one."""
    if value is None:
        return []
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ValueError(f"Invalid SARIF {field}: expected an array of objects")
    return value


def _tool(driver: Mapping[str, Any]) -> str:
    name = driver.get("name")
    return _TOOLS.get(name.strip().lower(), "other") if isinstance(name, str) else "other"


def _components(run: Mapping[str, Any]) -> list[dict[str, Any]]:
    tool = _dict(run.get("tool"))
    extensions = tool.get("extensions")
    return [_dict(tool.get("driver"))] + [
        _dict(item) for item in (extensions if isinstance(extensions, list) else [])
    ]


def _descriptor(note: Mapping[str, Any], run: Mapping[str, Any]) -> tuple[str | None, object]:
    """The notification's descriptor ID and that descriptor's default level, if it states one."""
    reference = _dict(note.get("descriptor"))
    identifier = reference.get("id") if isinstance(reference.get("id"), str) else None
    components = _components(run)
    component = components[0]
    component_index = _dict(reference.get("toolComponent")).get("index")
    if type(component_index) is int and 0 <= component_index < len(components) - 1:
        component = components[component_index + 1]
    known = component.get("notifications")
    descriptors = [_dict(item) for item in known] if isinstance(known, list) else []
    found: dict[str, Any] = {}
    index = reference.get("index")
    if type(index) is int and 0 <= index < len(descriptors):
        found = descriptors[index]
    elif identifier is not None:
        found = next((item for item in descriptors if item.get("id") == identifier), {})
    if identifier is None and isinstance(found.get("id"), str):
        identifier = found["id"]
    return identifier, _dict(found.get("defaultConfiguration")).get("level")


def _level(
    note: Mapping[str, Any],
    identifier: str | None,
    descriptor_default: object,
    invocation: Mapping[str, Any],
) -> tuple[str, str]:
    """The level and where it comes from (SARIF 2.1.0 section 3.58.6)."""
    own = note.get("level")
    if own is not None:
        # A level that is not one of the four values (or not a string at all) is read as the
        # default, a warning, never as less.
        known = isinstance(own, str) and own in _LEVELS
        return (str(own), "notification") if known else ("warning", "invalid")
    overrides = invocation.get("notificationConfigurationOverrides")
    for override in overrides if isinstance(overrides, list) else []:
        entry = _dict(override)
        if identifier is not None and _dict(entry.get("descriptor")).get("id") == identifier:
            level = _dict(entry.get("configuration")).get("level")
            if isinstance(level, str) and level in _LEVELS:
                return level, "override"
    if isinstance(descriptor_default, str) and descriptor_default in _LEVELS:
        return descriptor_default, "descriptor"
    return "warning", "default"


def _uri(location: object) -> str | None:
    artifact = _dict(_dict(_dict(location).get("physicalLocation")).get("artifactLocation"))
    uri = artifact.get("uri")
    return uri if isinstance(uri, str) and uri else None


def _name_key(path: str) -> str:
    """One spelling per file path for the coverage sets: forward slashes, no leading "./"."""
    path = path.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path


def _below_source(uri: str, source_root: Path | None) -> tuple[str, str] | None:
    """(the name v1 would give the file, its coverage key), or None for a URI outside the source.

    A relative URI is named as written, without a leading "./", as `sarif.unanalysed_files` does.
    An absolute `file:` URI (ESLint's formatter) is a file of the scan only below `source_root`,
    read as `eslint._relative_path` reads it.
    """
    if _ABSOLUTE_URI.match(uri):
        if source_root is None:
            return None
        prefix = source_root.resolve().as_uri().rstrip("/") + "/"
        if not uri.startswith(prefix):
            return None
        name = unquote(uri[len(prefix) :])
        return name, _name_key(name)
    return uri.removeprefix("./"), _name_key(unquote(uri))


def _classify(tool: str, array: str, identifier: str | None, level: str) -> str:
    if tool == "codeql" and identifier is not None:
        if _CODEQL_EXPECTED.match(identifier):
            return "coverage_expected"
        if _CODEQL_EXTRACTED.match(identifier):
            return "coverage_analysed"
    if level in {"none", "note"}:
        return "operational"
    if (tool, array, identifier, level) == ("eslint", "configuration", "ESL0999", "warning"):
        # A message without a rule that is not fatal: the formatter writes fatal ones as errors.
        # It stops nothing; whether its file was linted depends on the message (`read_run`).
        return "operational"
    return "analysis_error"


def _eslint_notice_of_a_linted_file(text: str) -> bool:
    """Whether a non-fatal ESLint message without a rule is one ESLint writes while linting.

    The one form the stored logs hold is an inline directive that `noInlineConfig` switches off.
    Any other such message (ESLint also warns about a file it ignored, which the adapter's
    `--no-warn-ignored` suppresses) is no evidence that its file was linted.
    """
    return text.rstrip().endswith(_ESLINT_DIRECTIVE_NOTICE)


def _timed_out_file(path: str, source_root: Path | None) -> str | None:
    """The coverage key of a file a Semgrep timeout message names; None when it cannot be told.

    Semgrep names the file as it was given the target: a path below the scanned folder. An
    absolute path is a file of the scan only below `source_root`.
    """
    if not _ABSOLUTE_URI.match(path):
        return _name_key(path)
    if source_root is None:
        return None
    try:
        return Path(path).resolve().relative_to(source_root.resolve()).as_posix()
    except (OSError, ValueError):
        return None


def _threshold(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"Invalid Semgrep timeout threshold: {value!r}")
    return value


def _threshold_of(record: object) -> int:
    """`--timeout-threshold` of the step's own command line, else Semgrep's default."""
    argv = record.get("argv") if isinstance(record, Mapping) else None
    words = [str(word) for word in argv] if isinstance(argv, list) else []
    for index, word in enumerate(words):
        given = None
        if word == "--timeout-threshold" and index + 1 < len(words):
            given = words[index + 1]
        elif word.startswith("--timeout-threshold="):
            given = word.split("=", 1)[1]
        if given is not None and given.isdecimal():
            return int(given)
    return SEMGREP_TIMEOUT_THRESHOLD


def _message_path(tool: str, identifier: str | None, text: str) -> str | None:
    if tool != "semgrep" or not text:
        return None
    first = text.split("\n", 1)[0]
    pattern = _SEMGREP_TIMEOUT_MESSAGE if identifier == "Timeout" else _SEMGREP_PARSE_MESSAGE
    match = pattern.match(first)
    return match.group("path") if match else None


@dataclass(frozen=True, slots=True)
class FileCoverage:
    """What one SARIF log says about each file: three states, never two."""

    # The SARIF field the tool's positive evidence was read from; None when it gives none.
    evidence: str | None
    analysed: frozenset[str]
    failed: frozenset[str]
    # Files the tool names without saying whether it analysed them (CodeQL's baseline).
    expected: frozenset[str]
    # False when the run failed as a whole, or an error names no file of the source: then no
    # file is known to be analysed.
    failures_located: bool
    # Files Semgrep stopped analysing: as many rule timeouts as its skip threshold. Named by the
    # message text of the timeouts, which is all the log has; they fail the file here and are
    # never among the files `unanalysed_files` names.
    skipped: frozenset[str] = frozenset()
    # (file, rule): a rule the log says did not finish on that file (a Semgrep rule timeout).
    rule_failures: frozenset[tuple[str, str]] = frozenset()

    def rules_failed(self, path: str) -> frozenset[str]:
        """The rules the log says did not finish on the file. Non-empty: the file is at best
        partially covered, whatever `state` answers; empty says nothing about any rule."""
        key = _name_key(path)
        return frozenset(rule for name, rule in self.rule_failures if name == key)

    def rule_state(self, path: str, rule: str) -> CoverageState:
        """The state of one rule on one file; `rule` as the tool's notification spells it.

        `failed`: the log says that rule did not finish on that file, or an error is located in
        the file itself. `analysed`: the tool's evidence covers the whole file for every rule of
        the run and nothing says otherwise. Else `unknown` - also for every other rule of a file
        Semgrep skipped: it ran before the skip or not at all, and the log does not say which.
        """
        key = _name_key(path)
        if key in self.failed or (key, rule) in self.rule_failures:
            return "failed"
        if key in self.skipped or any(name == key for name, _ in self.rule_failures):
            return "unknown"
        return self.state(path)

    def state(self, path: str) -> CoverageState:
        """The state of a file, given by its path below the source root (not a URI)."""
        key = _name_key(path)
        if key in self.failed or key in self.skipped:
            return "failed"
        if self.failures_located and key in self.analysed:
            return "analysed"
        return "unknown"


@dataclass(frozen=True, slots=True)
class RunReading:
    """A SARIF log's statements about its run, as reader v2 reads them."""

    record: dict[str, Any]
    coverage: FileCoverage

    @property
    def complete(self) -> bool:
        return not self.record["incomplete"]

    @property
    def unanalysed_files(self) -> list[str]:
        """The files of an incomplete run, when its log ties every failure to a file; else none.

        The contract of `sarif.unanalysed_files`: an empty list means "the log names no file",
        which every caller reads as "unknown", never as "nothing failed".
        """
        if self.complete or not self.record["files_known"]:
            return []
        return list(self.record["failed_files"])


def read_run(
    document: object,
    *,
    source_root: Path | None = None,
    semgrep_timeout_threshold: int = SEMGREP_TIMEOUT_THRESHOLD,
) -> RunReading:
    """Read the runs of a parsed SARIF 2.1.0 log; ValueError when it is not one.

    `semgrep_timeout_threshold` is the `--timeout-threshold` the Semgrep scan ran with (0: no
    limit, no file is skipped for timeouts).
    """
    threshold = _threshold(semgrep_timeout_threshold)
    root = _dict(document)
    if root.get("version") != "2.1.0" or not isinstance(root.get("runs"), list):
        raise ValueError("Invalid SARIF 2.1.0 document")
    tools: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    errors: list[dict[str, Any]] = []
    reasons: set[str] = set()
    executions: list[bool | None] = []
    failed: dict[str, str] = {}
    message_paths: set[str] = set()
    analysed: set[str] = set()
    not_shown: set[str] = set()
    expected: set[str] = set()
    evidence: set[str] = set()
    error_count = unlocated = outside = 0
    whole_run_failed = False
    semgrep_read = False
    timeouts: dict[str, set[str]] = {}
    skipped: set[str] = set()
    timeouts_not_attributed = 0

    for run in _dicts(root.get("runs"), "runs"):
        driver = _dict(_dict(run.get("tool")).get("driver"))
        tool = _tool(driver)
        version = driver.get("semanticVersion") or driver.get("version")
        tools.append({"name": driver.get("name"), "version": version, "read_as": tool})
        if "results" not in run:
            # A rule-metadata export may omit results, but it cannot prove a scan completed.
            reasons.add("results_missing")
            whole_run_failed = True
        run_located = run_unlocated = 0
        run_timeouts: dict[str, list[str]] = {}
        semgrep_read = semgrep_read or tool == "semgrep"
        unsuccessful = False
        invocations = _dicts(run.get("invocations"), "invocations")
        if not invocations:
            executions.append(None)
        for invocation in invocations:
            successful = invocation.get("executionSuccessful")
            executions.append(successful if isinstance(successful, bool) else None)
            unsuccessful = unsuccessful or successful is False
            for array, kind in _ARRAYS:
                for note in _dicts(invocation.get(array), array):
                    identifier, default = _descriptor(note, run)
                    level, level_source = _level(note, identifier, default, invocation)
                    category = _classify(tool, kind, identifier, level)
                    locations = note.get("locations")
                    uris = [
                        uri
                        for uri in map(_uri, locations if isinstance(locations, list) else [])
                        if uri is not None
                    ]
                    counts[
                        "|".join(
                            (kind, level, identifier or "-", category, "located" if uris else "-")
                        )
                    ] += 1
                    if category in {"coverage_expected", "coverage_analysed"}:
                        keys = {
                            named[1]
                            for named in (_below_source(uri, source_root) for uri in uris)
                            if named is not None
                        }
                        if category == "coverage_expected":
                            expected.update(keys)
                        else:
                            analysed.update(keys)
                            evidence.add(f"toolExecutionNotifications of {identifier}")
                        continue
                    text = _dict(note.get("message")).get("text")
                    text = text if isinstance(text, str) else ""
                    if category != "analysis_error":
                        if (
                            tool == "eslint"
                            and level == "warning"
                            and not _eslint_notice_of_a_linted_file(text)
                        ):
                            # An unrecognised non-fatal message: its file is not shown linted.
                            not_shown.update(
                                named[1]
                                for named in (_below_source(uri, source_root) for uri in uris)
                                if named is not None
                            )
                        continue
                    error_count += 1
                    reasons.add("analysis_error")
                    paths: list[str] = []
                    for uri in uris:
                        named = _below_source(uri, source_root)
                        if named is None:
                            outside += 1
                            paths.append(uri)
                        else:
                            failed.setdefault(named[1], named[0])
                            paths.append(named[0])
                    if uris:
                        run_located += 1
                    else:
                        run_unlocated += 1
                    message_path = _message_path(tool, identifier, text)
                    if message_path is not None:
                        message_paths.add(message_path)
                    if tool == "semgrep" and identifier == "Timeout":
                        timed_out = (
                            _timed_out_file(message_path, source_root)
                            if message_path is not None
                            else None
                        )
                        if timed_out is None:
                            timeouts_not_attributed += 1
                        else:
                            named_rule = _SEMGREP_TIMEOUT_MESSAGE.match(text.split("\n", 1)[0])
                            run_timeouts.setdefault(timed_out, []).append(
                                named_rule.group("rule") if named_rule else "?"
                            )
                    rule = _dict(note.get("associatedRule")).get("id")
                    if len(errors) < MAX_ERRORS_KEPT:
                        errors.append(
                            {
                                "notification": kind,
                                "level": level,
                                "level_from": level_source,
                                "descriptor": identifier,
                                "about": _ERROR_DETAILS.get(
                                    (tool, identifier or ""), "unspecified"
                                ),
                                "paths": paths,
                                "message_path": message_path,
                                "rule": rule if isinstance(rule, str) else None,
                                "message": text.split("\n", 1)[0][:300],
                            }
                        )
        unlocated += run_unlocated
        # One Semgrep process counts its own timeouts: the threshold is met within one run.
        for name, rules in run_timeouts.items():
            timeouts.setdefault(name, set()).update(rules)
            if threshold and len(rules) >= threshold:
                skipped.add(name)
        if unsuccessful:
            reasons.add("execution_unsuccessful")
            # The ESLint formatter sets this exactly when it wrote an error notification, so the
            # failure is those files'. From any other tool it is a statement about the whole run.
            if not (tool == "eslint" and run_located and not run_unlocated):
                whole_run_failed = True
        # Positive evidence that is not a notification.
        if tool == "bandit":
            metrics = _dict(run.get("properties")).get("metrics")
            if isinstance(metrics, dict):
                evidence.add("runs[].properties.metrics")
                analysed.update(_name_key(name) for name in metrics if name != "_totals")
        elif tool == "eslint":
            artifacts = run.get("artifacts")
            if isinstance(artifacts, list):
                evidence.add("runs[].artifacts")
                for artifact in artifacts:
                    listed = _dict(_dict(artifact).get("location")).get("uri")
                    linted = _below_source(listed, source_root) if isinstance(listed, str) else None
                    if linted is not None:
                        analysed.add(linted[1])

    failures_located = not whole_run_failed and unlocated == 0 and outside == 0
    analysed -= set(failed) | not_shown | skipped
    coverage = FileCoverage(
        evidence="; ".join(sorted(evidence)) or None,
        analysed=frozenset(analysed),
        failed=frozenset(failed),
        expected=frozenset(expected),
        failures_located=failures_located,
        skipped=frozenset(skipped),
        rule_failures=frozenset((name, rule) for name, rules in timeouts.items() for rule in rules),
    )
    known_analysed = coverage.analysed if failures_located else frozenset()
    record: dict[str, Any] = {
        "reader": READER_V2,
        "classes": CLASS_TABLE,
        "tools": tools,
        "execution_successful": executions,
        "notifications": dict(sorted(counts.items())),
        "incomplete": sorted(reasons),
        "errors": errors,
        "errors_not_listed": error_count - len(errors),
        "errors_without_location": unlocated,
        "locations_outside_source": outside,
        "failed_files": sorted(failed.values()),
        # Whether `failed_files` is every file the log's failures concern.
        "files_known": bool(reasons) and failures_located and bool(failed),
        "message_paths": sorted(message_paths),
        "coverage": {
            "evidence": coverage.evidence,
            "analysed": len(known_analysed),
            "failed": len(coverage.failed),
            "expected": len(coverage.expected),
            "expected_unknown": len(coverage.expected - coverage.failed - known_analysed),
        },
    }
    if semgrep_read:
        # Coverage only: none of this reaches `failed_files`, `files_known` or the run's state.
        record["coverage"]["skipped"] = len(skipped)
        record["semgrep_timeouts"] = {
            "rule": SEMGREP_SKIP_RULE,
            "threshold": threshold,
            "files": {name: sorted(rules) for name, rules in sorted(timeouts.items())},
            "files_at_threshold": sorted(skipped),
            "not_attributed": timeouts_not_attributed,
        }
    return RunReading(record=record, coverage=coverage)


def read_run_file(
    path: Path,
    *,
    source_root: Path | None = None,
    semgrep_timeout_threshold: int = SEMGREP_TIMEOUT_THRESHOLD,
) -> RunReading:
    return read_run(
        json.loads(path.read_text(encoding="utf-8")),
        source_root=source_root,
        semgrep_timeout_threshold=semgrep_timeout_threshold,
    )


def check_reader(reader: object) -> str | None:
    """The reader a config names (None: the default, v1); ValueError for an unknown name."""
    if reader is None:
        return None
    if not isinstance(reader, str) or reader not in READERS:
        raise ValueError(f"Unknown SARIF reader: {reader!r}")
    return reader


def reader_kwargs(config: Mapping[str, Any]) -> dict[str, Any]:
    """The `sarif_reader` argument for a config (or a call's arguments) that names a reader.

    Empty for one that names none, so a pipeline stand-in that knows nothing of the key is called
    exactly as before.
    """
    reader = check_reader(config.get(CONFIG_KEY))
    return {} if reader is None else {CONFIG_KEY: reader}


def step_complete(
    sarif: Path,
    record: object,
    complete: bool,
    *,
    reader: str | None,
    source_root: Path | None = None,
) -> bool:
    """Whether the step's log shows a complete run, by the reader the config names.

    Without a reader, or with v1, `complete` (what `sarif_findings` returned) comes back and the
    step record is not touched. With v2 the log is read by `read_run`, the reading is kept in the
    step record as `sarif_run` (an extra key: `ProcessRecord` is pinned by a study's manifest),
    and its answer replaces `complete`.
    """
    if check_reader(reader) in {None, READER_V1}:
        return complete
    reading = read_run_file(
        sarif, source_root=source_root, semgrep_timeout_threshold=_threshold_of(record)
    )
    cast(MutableMapping[str, Any], record)["sarif_run"] = reading.record
    return reading.complete


def unanalysed_files(
    raw: bytes, *, reader: str | None, source_root: Path | None = None
) -> list[str]:
    """`sarif.unanalysed_files` by the reader the config names.

    v2 names files only when every failure of the log is located in a file below the source
    root; a log it cannot read names none. An empty list is "unknown" to every caller.
    """
    if check_reader(reader) in {None, READER_V1}:
        return reader_v1.unanalysed_files(raw)
    try:
        return read_run(json.loads(raw), source_root=source_root).unanalysed_files
    except ValueError:
        return []
