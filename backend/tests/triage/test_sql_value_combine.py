"""Port the measured combine cases using in-memory evidence and real decisions."""

import copy
import itertools
from typing import Any

import pytest

from app.triage import sql_value_combine as combine

TEXT = "st/cwe-89-py/sql-text-not-data"
CALL = "st/cwe-89-py/sql-call-not-data"


def evidence(rule=TEXT, path="db.py", start=10, end=None):
    return combine.EvidenceResult(rule, path, start, 1, start if end is None else end, 1)


@pytest.fixture
def inputs():
    units: list[dict[str, Any]] = [
        {
            "unit_id": "u1",
            "repository": "repo",
            "source_root": "trees/E7__repo/src",
            "path": "db.py",
            "sink_span": {"startLine": 10, "endLine": 12},
            "alerts": [
                {
                    "raw_id": "a1",
                    "tool": "bandit",
                    "rule": "B608",
                    "region": {
                        "startLine": 10,
                        "startColumn": 1,
                        "endLine": 12,
                        "endColumn": 30,
                    },
                }
            ],
        }
    ]
    origins: list[dict[str, Any]] = [
        {
            "unit_id": "u1",
            "alerts": [
                {
                    "raw_id": "a1",
                    "delivered": True,
                    "values": [
                        {
                            "text": "count",
                            "class": "numeric",
                            "detail": {},
                            "line": 10,
                            "col": 4,
                            "end_line": 10,
                            "end_col": 9,
                        }
                    ],
                }
            ],
        }
    ]
    pyright: list[dict[str, Any]] = [
        {
            "unit_id": "u1",
            "alerts": [
                {
                    "raw_id": "a1",
                    "values": [
                        {
                            "line": 10,
                            "col": 4,
                            "text": "count",
                            "confirms": True,
                            "pyright_type": "int",
                            "note": "",
                        }
                    ],
                }
            ],
        }
    ]
    return units, origins, pyright


def decision(inputs, results=None):
    output = combine.combine(
        inputs[0], inputs[1], inputs[2], [evidence()] if results is None else results
    )
    unit = output["units"][0]
    return unit, unit["alerts"][0]


@pytest.mark.parametrize(
    ("c", "a", "p", "delivered"), list(itertools.product((False, True), repeat=4))
)
def test_complete_boolean_rule(inputs, c, a, p, delivered):
    _, origins, pyright = inputs
    origins[0]["alerts"][0]["delivered"] = delivered
    origins[0]["alerts"][0]["values"][0]["class"] = "numeric" if a else "unresolved"
    pyright[0]["alerts"][0]["values"][0]["confirms"] = p
    unit, alert = decision(inputs, [evidence()] if c else [])
    assert (alert["C"], alert["A"], alert["P"]) == (c, a and delivered, p)
    assert unit["moved"] is (c and delivered and (a or p))


@pytest.mark.parametrize(
    "classification",
    [
        "literal",
        "numeric",
        "placeholder",
        "const_name",
        "loop_literal",
        "proven_escaped",
        "proven_allowlisted",
        "unresolved",
    ],
)
def test_all_allowed_classes_and_excluded_gate2_classes(inputs, classification):
    _, origins, pyright = inputs
    pyright[0]["alerts"][0]["values"][0]["confirms"] = False
    origins[0]["alerts"][0]["values"][0]["class"] = classification
    unit, alert = decision(inputs)
    allowed = classification in {"literal", "numeric", "placeholder", "const_name", "loop_literal"}
    assert unit["moved"] is allowed
    assert alert["why_not"]["A"] == ([] if allowed else [f"class:{classification}"])


@pytest.mark.parametrize("delivered", [True, False])
def test_no_values_and_delivery(inputs, delivered):
    _, origins, pyright = inputs
    origins[0]["alerts"][0]["values"] = []
    origins[0]["alerts"][0]["delivered"] = delivered
    pyright[0]["alerts"][0]["values"] = []
    unit, alert = decision(inputs)
    assert (unit["moved"], alert["A"], alert["P"]) == (delivered, delivered, True)
    assert alert["why_not"]["A"] == ([] if delivered else ["not_delivered"])


def test_every_value_required_and_failure_reasons(inputs):
    _, origins, pyright = inputs
    origin = origins[0]["alerts"][0]
    origin["values"].append({**origin["values"][0], "text": "other", "class": "proven_escaped"})
    values = pyright[0]["alerts"][0]["values"]
    values.append({**values[0], "text": "other", "confirms": False, "pyright_type": "str"})
    unit, alert = decision(inputs)
    assert unit["moved"] is False
    assert alert["why_not"] == {"C": [], "A": ["class:proven_escaped"], "P": ["pyright:str"]}
    values[1]["pyright_type"] = None
    assert decision(inputs)[1]["why_not"]["P"] == ["pyright:unknown"]


@pytest.mark.parametrize(
    ("start", "end", "expected"),
    [(10, 10, True), (8, 10, True), (8, 14, True), (11, 14, False), (1, 9, False)],
)
def test_bandit_exact_start_and_containing_fallback(inputs, start, end, expected):
    unit, alert = decision(inputs, [evidence(start=start, end=end)])
    assert (unit["moved"], alert["C"]) == (expected, expected)


@pytest.mark.parametrize(
    ("start", "end", "expected"),
    [(10, 10, True), (12, 15, True), (9, 12, False), (13, 13, False)],
)
def test_semgrep_requires_call_start_within_inclusive_alert_span(inputs, start, end, expected):
    inputs[0][0]["alerts"][0]["tool"] = "semgrep"
    unit, alert = decision(inputs, [evidence(CALL, start=start, end=end)])
    assert (unit["moved"], alert["C"]) == (expected, expected)


@pytest.mark.parametrize("tool", ["bandit", "semgrep"])
@pytest.mark.parametrize("failure", ["wrong_rule", "wrong_file", "text_examined", "call_examined"])
def test_wrong_rule_file_and_examined_results_do_not_prove(inputs, tool, failure):
    inputs[0][0]["alerts"][0]["tool"] = tool
    rule = TEXT if tool == "bandit" else CALL
    if failure == "wrong_rule":
        result = evidence(CALL if tool == "bandit" else TEXT)
    elif failure == "wrong_file":
        result = evidence(rule, path="other/db.py")
    else:
        result = evidence(
            f"st/cwe-89-py/sql-{'text' if failure == 'text_examined' else 'call'}-examined"
        )
    unit, alert = decision(inputs, [result])
    assert unit["moved"] is False
    assert alert["why_not"]["C"] == ["no_codeql_result"]


def test_codeql_flow_alert_is_never_proven_by_pattern(inputs):
    inputs[0][0]["alerts"][0]["tool"] = "codeql"
    unit, alert = decision(inputs, [evidence(), evidence(CALL)])
    assert unit["moved"] is False
    assert (alert["C"], alert["A"], alert["P"]) == (False, True, True)
    assert alert["why_not"]["C"] == ["no_codeql_result"]


@pytest.mark.parametrize("missing_sarif", [True, False], ids=["missing", "empty-results"])
def test_missing_sarif_becomes_empty_evidence(inputs, missing_sarif):
    results = [] if missing_sarif else combine.results_from_sarif({"runs": [{"results": []}]})
    unit, alert = decision(inputs, results)
    assert unit["moved"] is False
    assert alert["why_not"]["C"] == ["no_codeql_result"]


def test_portable_paths_uri_decoding_and_multiple_runs(inputs):
    inputs[0][0]["source_root"] = "C:\\trees\\E7__repo\\src\\"
    inputs[0][0]["path"] = "pkg\\db file.py"
    results = combine.results_from_sarif(
        {
            "runs": [
                {"results": []},
                {
                    "results": [
                        {
                            "ruleId": TEXT,
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "./pkg/db%20file.py"},
                                        "region": {"startLine": 10},
                                    }
                                }
                            ],
                        }
                    ]
                },
            ]
        }
    )
    assert decision(inputs, results)[0]["moved"] is True


def test_every_alert_is_required_and_matched_by_raw_id(inputs):
    units, origins, pyright = inputs
    units[0]["alerts"].append({**units[0]["alerts"][0], "raw_id": "a2", "tool": "codeql"})
    for source in (origins, pyright):
        source[0]["alerts"].insert(0, {**source[0]["alerts"][0], "raw_id": "a2"})
    unit, _ = decision(inputs)
    assert unit["moved"] is False
    assert [alert["raw_id"] for alert in unit["alerts"]] == ["a1", "a2"]


def test_totals_repositories_and_source_only_count(inputs):
    units, origins, pyright = inputs
    for identity, repository in (("u2", "repo"), ("u3", "second"), ("u4", "third")):
        units.append({**copy.deepcopy(units[0]), "unit_id": identity, "repository": repository})
        origins.append({**copy.deepcopy(origins[0]), "unit_id": identity})
        pyright.append({**copy.deepcopy(pyright[0]), "unit_id": identity})
    origins[3]["alerts"][0]["values"][0]["class"] = "unresolved"
    pyright[3]["alerts"][0]["values"][0]["confirms"] = False
    assert combine.combine(inputs[0], inputs[1], inputs[2], [evidence()])["totals"] == {
        "units": 4,
        "moved": 3,
        "moved_by_repository": {"repo": 2, "second": 1},
        "alerts_proven_by_source": {"C": 4, "A": 3, "P": 3},
        "alerts_proven_by_C_but_neither_A_nor_P": 1,
    }


def test_missing_sarif_is_local_to_its_source_root(inputs):
    # EvidenceResult has no root identity: the caller supplies each root's own list.
    other = copy.deepcopy(inputs)
    for source in other:
        source[0]["unit_id"] = "u2"
    other[0][0]["source_root"] = "trees/other/src"
    assert [decision(inputs, [evidence()])[0]["moved"], decision(other, [])[0]["moved"]] == [
        True,
        False,
    ]


@pytest.mark.parametrize("delivered", [True, False])
def test_removed_must_keep_reporting_does_not_change_decisions(inputs, delivered):
    # The port returns ordinary decisions; historical must-keep reporting was CLI-only.
    inputs[1][0]["alerts"][0]["delivered"] = delivered
    result = combine.combine(inputs[0], inputs[1], inputs[2], [evidence()])
    assert result["units"][0]["moved"] is delivered
    assert set(result) == {"units", "totals"}


def test_empty_population():
    result = combine.combine([], [], [], [])
    assert result["units"] == []
    assert result["totals"] == {
        "units": 0,
        "moved": 0,
        "moved_by_repository": {},
        "alerts_proven_by_source": {"C": 0, "A": 0, "P": 0},
        "alerts_proven_by_C_but_neither_A_nor_P": 0,
    }


@pytest.mark.parametrize("failure", ["unit", "alert", "duplicate", "value_count", "value_identity"])
def test_misaligned_or_missing_evidence_raises(inputs, failure):
    _, origins, pyright = inputs
    if failure == "unit":
        pyright.clear()
    elif failure == "alert":
        pyright[0]["alerts"].clear()
    elif failure == "duplicate":
        origins.append(copy.deepcopy(origins[0]))
    elif failure == "value_count":
        pyright[0]["alerts"][0]["values"].clear()
    else:
        pyright[0]["alerts"][0]["values"][0]["text"] = "wrong"
    with pytest.raises(ValueError):
        combine.combine(inputs[0], inputs[1], inputs[2], [evidence()])


def test_in_memory_combine_does_not_overwrite_existing_output(inputs, tmp_path):
    output = tmp_path / "out.json"
    output.write_text("existing output", encoding="utf-8")
    assert (
        combine.combine(inputs[0], inputs[1], inputs[2], [evidence()])["units"][0]["moved"] is True
    )
    assert output.read_text(encoding="utf-8") == "existing output"
