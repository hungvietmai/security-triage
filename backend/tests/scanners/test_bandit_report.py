"""Bandit's JSON report written out as SARIF: the boundary rules of `app.scanners.bandit_report`.

The equality with Bandit's own SARIF on real repositories is checked outside the test suite
(artifacts/cwe89-modes/bandit-json/equivalence.py); these tests pin the cases where the converter
must differ from, or not crash like, Bandit's formatter.
"""

import json
from pathlib import Path

import pytest

from app.scanners.bandit_report import sarif_from_bandit_json
from app.scanners.sarif import sarif_findings


def _issue(line_range, code, severity="MEDIUM", filename="./pkg/db.py"):
    return {
        "filename": filename,
        "line_number": line_range[-1],
        "line_range": line_range,
        "col_offset": 4,
        "end_col_offset": 20,
        "test_id": "B608",
        "test_name": "hardcoded_sql_expressions",
        "issue_text": "Possible SQL injection vector through string-based query construction.",
        "issue_severity": severity,
        "issue_confidence": "LOW",
        "issue_cwe": {"id": 89, "link": "https://cwe.mitre.org/data/definitions/89.html"},
        "more_info": "https://bandit.readthedocs.io/en/1.9.4/plugins/b608.html",
        "code": code,
    }


def _region(report):
    result = sarif_from_bandit_json(report, version="1.9.4")["runs"][0]["results"][0]
    return result, result["locations"][0]["physicalLocation"]


def test_a_region_is_written_as_banditS_formatter_writes_it():
    code = "11 x = 1\n12 q = 'SELECT ' + a\n13 run(q)\n"
    result, location = _region({"results": [_issue([12, 13, 14], code)], "errors": []})
    # End line is the range's second line, Bandit's choice; columns are offsets + 1.
    assert location["region"] == {
        "startLine": 12,
        "endLine": 13,
        "startColumn": 5,
        "endColumn": 21,
        "snippet": {"text": "q = 'SELECT ' + a\n"},
    }
    assert location["contextRegion"] == {
        "startLine": 11,
        "endLine": 13,
        "snippet": {"text": "x = 1\nq = 'SELECT ' + a\nrun(q)\n"},
    }
    assert location["artifactLocation"] == {"uri": "pkg/db.py"}
    # SARIF's default level is left out, as Bandit's serializer does; others are written.
    assert "level" not in result
    high, _ = _region({"results": [_issue([12], code, severity="HIGH")], "errors": []})
    assert high["level"] == "error"


@pytest.mark.parametrize(
    ("line_range", "excerpt_from"),
    [
        # datasette: Bandit's index falls past the excerpt, its formatter raises.
        (list(range(47, 352)), 350),
        # pypika: a small negative index, Bandit writes another line's text without failing.
        ([32, 33, 34], 34),
    ],
)
def test_an_excerpt_without_the_first_line_gives_no_snippet(line_range, excerpt_from):
    code = "".join(f"{n} line {n}\n" for n in range(excerpt_from, excerpt_from + 7))
    _, location = _region({"results": [_issue(line_range, code)], "errors": []})
    assert "snippet" not in location["region"]
    assert location["region"]["startLine"] == line_range[0]
    assert location["contextRegion"]["startLine"] == excerpt_from


def test_a_skipped_file_makes_the_run_incomplete_and_is_named(tmp_path: Path):
    report = {
        "results": [],
        "errors": [{"filename": "./bad file.py", "reason": "syntax error while parsing AST"}],
    }
    log = sarif_from_bandit_json(report, version="1.9.4")
    ((note),) = log["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert note["level"] == "error"
    assert note["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "bad%20file.py"
    path = tmp_path / "b.sarif"
    path.write_text(json.dumps(log), encoding="utf-8")
    assert sarif_findings(path, "bandit-sql-injection", "0" * 64) == ([], False)
    # Nothing found and nothing skipped is a complete run with no results.
    path.write_text(
        json.dumps(sarif_from_bandit_json({"results": [], "errors": []}, version="1.9.4")),
        encoding="utf-8",
    )
    assert sarif_findings(path, "bandit-sql-injection", "0" * 64) == ([], True)


@pytest.mark.parametrize(
    "report",
    [[], {"errors": []}, {"results": [{"test_id": "B608"}], "errors": []}, {"results": ["x"]}],
)
def test_a_report_that_is_not_banditS_json_is_refused(report):
    with pytest.raises(ValueError, match="Bandit's JSON report"):
        sarif_from_bandit_json(report, version="1.9.4")
