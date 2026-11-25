"""Bandit's JSON report, written out as the SARIF log Bandit's own formatter would write.

Bandit 1.9.4 (the pinned version; the main branch has the same code on 2026-11-20) cannot always
write SARIF. `bandit/formatters/sarif.py` reads the snippet of an issue at index "first line of the
issue's range - first line of its code excerpt". Bandit centres the excerpt on the line it
reports, so for an issue on a multi-line string the excerpt can start after the range does: the
index falls outside it, the formatter raises, Bandit exits 1 and leaves an empty SARIF file, and
every alert of the run is lost (seen on `datasette/fixtures.py`: a range of lines 47-351, an
excerpt from line 350). The JSON formatter has no such step.

A profile opts in with `"report": "json-to-sarif-v1"` in its Bandit block. The pass then asks
Bandit for JSON, keeps that file as the raw record, and writes the SARIF log from it here, field by
field as `bandit/formatters/sarif.py` does:

- one run, driver "Bandit" (organization PyCQA, the pinned version), the metrics as properties;
- one rule per test ID, in order of first use: name, help URI (the JSON's `more_info`, the same
  `docs_utils.get_url`), the CWE tag and the precision of the issue that introduced it;
- per issue, in the JSON's order: rule ID and index, message, level from severity, confidence and
  severity as properties, the file as a relative URI, and the region. Start line = the first line of
  the range; end line = its *second* line (Bandit's own choice, kept so that units do not move);
  columns = offsets + 1; the snippet line and the context region from the code excerpt.

The JSON lists issues sorted by file name, a stable sort of the order the SARIF formatter writes
(Bandit scans its sorted file list in order), so result indices are the same. Both formatters read
an excerpt of at most three lines (`-n` defaults to 3; `as_dict()` defaults to 3).

Two deliberate differences, both about data Bandit's SARIF loses or does not flag:

- when the excerpt does not hold the first line of the range, the region has no snippet; the
  context region keeps the excerpt. Bandit's index is then negative: past the excerpt's length
  Bandit crashes; within it, Python counts from the end and Bandit writes the snippet of another
  line (seen on `kayak/pypika`: range from line 32, excerpt from line 34, snippet of line 39);
- files Bandit could not analyse (the JSON's `errors`) become tool *execution* notifications at
  level `error`, so the pass is partial and names the files it skipped. Bandit's SARIF lists them as
  tool *configuration* notifications, which `sarif_findings` does not count as missing data.
"""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import quote

# The ways a Bandit pass may produce its SARIF log.
SARIF = "sarif"
JSON_TO_SARIF = "json-to-sarif-v1"
REPORTS = (SARIF, JSON_TO_SARIF)
SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"


def convert_json_report(
    report: Path, sarif: Path, *, version: str | None, exit_code: object
) -> None:
    """Write the SARIF log of Bandit's JSON report to `sarif`; RuntimeError when unreadable."""
    try:
        log = sarif_from_bandit_json(
            json.loads(report.read_text(encoding="utf-8")), version=version
        )
    except ValueError as exc:
        raise RuntimeError(
            f"Bandit's JSON report cannot be read (bandit exit status {exit_code}): {exc}"
        ) from exc
    sarif.write_text(json.dumps(log, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _uri(file_name: str) -> str:
    """`bandit/formatters/sarif.py`'s `to_uri`, on the POSIX paths Bandit reports in the worker."""
    path = PurePosixPath(file_name)
    return path.as_uri() if path.is_absolute() else quote(path.as_posix())


def _excerpt(code: object) -> tuple[int, list[str]] | None:
    """`parse_code` of the SARIF formatter: the first line number and the excerpt's lines."""
    if not isinstance(code, str) or not code:
        return None
    lines = code.split("\n")
    ends_in_newline = lines[-1] == ""
    if ends_in_newline:
        lines.pop()
    first: int | None = None
    snippet: list[str] = []
    for line in lines:
        number, _, text = line.partition(" ")
        if first is None:
            if not number.isdigit():
                return None
            first = int(number)
        snippet.append(text + "\n")
    if first is None or not snippet:
        return None
    if not ends_in_newline:
        snippet[-1] = snippet[-1][:-1]
    return first, snippet


def _level(severity: object) -> str:
    return {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}.get(str(severity), "warning")


def _physical_location(issue: dict[str, Any]) -> dict[str, Any]:
    line_range = issue["line_range"]
    region: dict[str, Any] = {
        "startLine": line_range[0],
        "endLine": line_range[1] if len(line_range) > 1 else line_range[0],
        "startColumn": issue["col_offset"] + 1,
        "endColumn": issue["end_col_offset"] + 1,
    }
    location: dict[str, Any] = {"artifactLocation": {"uri": _uri(issue["filename"])}}
    excerpt = _excerpt(issue.get("code"))
    if excerpt is not None:
        first, lines = excerpt
        index = line_range[0] - first
        if 0 <= index < len(lines):
            region["snippet"] = {"text": lines[index]}
        location["contextRegion"] = {
            "startLine": first,
            "endLine": first + len(lines) - 1,
            "snippet": {"text": "".join(lines)},
        }
    location["region"] = region
    return location


def _rule(issue: dict[str, Any]) -> dict[str, Any]:
    cwe = issue.get("issue_cwe") or {}
    rule: dict[str, Any] = {
        "id": issue["test_id"],
        "name": issue["test_name"],
        "properties": {
            "tags": ["security", f"external/cwe/cwe-{cwe.get('id')}"],
            "precision": str(issue["issue_confidence"]).lower(),
        },
    }
    if issue.get("more_info"):
        rule["helpUri"] = issue["more_info"]
    return rule


def sarif_from_bandit_json(report: object, *, version: str | None) -> dict[str, Any]:
    """The SARIF 2.1.0 log of a Bandit JSON report; ValueError when the report is not one."""
    if not isinstance(report, dict):
        raise ValueError("Bandit's JSON report is not an object")
    issues, errors = report.get("results"), report.get("errors", [])
    if not isinstance(issues, list) or not isinstance(errors, list):
        raise ValueError("Bandit's JSON report has no list of results or errors")
    rules: dict[str, int] = {}
    descriptors: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    for issue in issues:
        if not isinstance(issue, dict):
            raise ValueError("Bandit's JSON report holds a result that is not an object")
        try:
            test_id = issue["test_id"]
            if test_id not in rules:
                rules[test_id] = len(descriptors)
                descriptors.append(_rule(issue))
            result: dict[str, Any] = {
                "ruleId": test_id,
                "ruleIndex": rules[test_id],
                "message": {"text": issue["issue_text"]},
            }
            level = _level(issue["issue_severity"])
            if level != "warning":
                # SARIF's default level; Bandit's serializer (sarif_om) leaves defaults out.
                result["level"] = level
            result["locations"] = [{"physicalLocation": _physical_location(issue)}]
            result["properties"] = {
                "issue_confidence": issue["issue_confidence"],
                "issue_severity": issue["issue_severity"],
            }
            results.append(result)
        except (KeyError, IndexError, TypeError) as exc:
            raise ValueError(f"Bandit's JSON report holds an incomplete result: {exc!r}") from exc
    invocation: dict[str, Any] = {"executionSuccessful": True}
    if isinstance(report.get("generated_at"), str):
        invocation["endTimeUtc"] = report["generated_at"]
    notes: list[dict[str, Any]] = []
    for error in errors:
        # Every entry is data the run lacks, whether or not it names the file.
        entry = error if isinstance(error, dict) else {"reason": str(error)}
        note: dict[str, Any] = {
            "level": "error",
            "message": {"text": str(entry.get("reason", ""))},
        }
        if entry.get("filename"):
            uri = _uri(str(entry["filename"]))
            note["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]
        notes.append(note)
    if notes:
        invocation["toolExecutionNotifications"] = notes
    driver: dict[str, Any] = {"name": "Bandit", "organization": "PyCQA"}
    if version:
        driver["semanticVersion"] = driver["version"] = version
    if descriptors:
        driver["rules"] = descriptors
    run: dict[str, Any] = {
        "tool": {"driver": driver},
        "invocations": [invocation],
        "results": results,
    }
    if isinstance(report.get("metrics"), dict):
        run["properties"] = {"metrics": report["metrics"]}
    return {"$schema": SCHEMA_URI, "version": "2.1.0", "runs": [run]}
