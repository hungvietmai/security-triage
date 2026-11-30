"""Synthetic workflows for the measured SQL value rule; no research sources are read."""

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from app.triage import sql_value_combine, sql_value_origins, sql_value_types


def fixture_unit(tmp_path: Path, source: str, tools: tuple[str, ...] = ("semgrep",)):
    (tmp_path / "sample.py").write_text(source, encoding="utf-8")
    return {
        "unit_id": "u1",
        "repository": "synthetic",
        "source_root": ".",
        "path": "sample.py",
        "alerts": [
            {
                "raw_id": f"a{index}",
                "tool": tool,
                "region": {"startLine": 2, "startColumn": 5, "endLine": 2},
            }
            for index, tool in enumerate(tools)
        ],
    }


def unconfirmed(origins):
    return [
        {
            "unit_id": unit["unit_id"],
            "alerts": [
                {
                    "raw_id": alert["raw_id"],
                    "values": [
                        {
                            **{key: value[key] for key in ("line", "col", "text")},
                            "confirms": False,
                            "pyright_type": "str",
                        }
                        for value in alert["values"]
                    ],
                }
                for alert in unit["alerts"]
            ],
        }
        for unit in origins
    ]


def call_evidence():
    return [
        sql_value_combine.EvidenceResult(
            "st/cwe-89-py/sql-call-not-data", "sample.py", 2, 99, 9, 100
        )
    ]


def test_literal_values_are_a(tmp_path):
    unit = fixture_unit(tmp_path, 'def query():\n    cursor.execute(f"SELECT {42}")\n')
    origins = sql_value_origins.classify([unit], tmp_path)
    result = sql_value_combine.combine([unit], origins, unconfirmed(origins), call_evidence())
    assert origins[0]["alerts"][0]["values"][0]["class"] == "literal"
    assert result["units"][0]["alerts"][0]["A"] is True
    assert result["units"][0]["moved"] is True


def test_parameter_value_is_not_a(tmp_path):
    unit = fixture_unit(tmp_path, 'def query(value):\n    cursor.execute(f"SELECT {value}")\n')
    origins = sql_value_origins.classify([unit], tmp_path)
    result = sql_value_combine.combine([unit], origins, unconfirmed(origins), call_evidence())
    assert origins[0]["alerts"][0]["values"][0]["class"] == "param"
    assert result["units"][0]["alerts"][0]["why_not"]["A"] == ["class:param"]
    assert result["units"][0]["moved"] is False


def test_unparsable_file_is_not_delivered(tmp_path):
    unit = fixture_unit(tmp_path, "def query(:\n    pass\n")
    origins = sql_value_origins.classify([unit], tmp_path)
    assert origins[0]["alerts"][0]["delivered"] is False
    assert origins[0]["alerts"][0]["values"][0]["class"] == "unresolved"
    assert origins[0]["notes"][0].startswith("source read/parse failure:")


def fake_pyright(inferred: str):
    def run(argv: list[str], cwd: Path, timeout: int) -> tuple[int, str]:
        assert timeout == 17
        if argv == ["pyright", "--version"]:
            return 0, "pyright 1.1.414\n"
        assert argv == ["pyright", "-p", str(cwd / "pyrightconfig.json"), "--outputjson"]
        config = json.loads((cwd / "pyrightconfig.json").read_text(encoding="utf-8"))
        assert config == {**sql_value_types.CONFIG, "include": ["sample.py"]}
        assert "reveal_type((value))" in (cwd / "sample.py").read_text(encoding="utf-8")
        return 1, json.dumps(
            {
                "generalDiagnostics": [
                    {
                        "severity": "information",
                        "file": str(cwd / "sample.py"),
                        "range": {"start": {"line": 1, "character": 4}},
                        "message": f'Type of "value" is "{inferred}"',
                    }
                ]
            }
        )

    return run


def confirm_fixture(tmp_path, run):
    unit = fixture_unit(tmp_path, 'def query(value):\n    cursor.execute(f"SELECT {value}")\n')
    origins = sql_value_origins.classify([unit], tmp_path)
    return sql_value_types.confirm(
        tmp_path, [unit], origins, work_dir=tmp_path / "work", run=run, timeout_seconds=17
    )


def test_pyright_literal_confirms(tmp_path):
    result = confirm_fixture(tmp_path, fake_pyright("Literal['users']"))
    assert result[0]["alerts"][0]["values"][0]["confirms"] is True


def test_pyright_str_does_not_confirm(tmp_path):
    result = confirm_fixture(tmp_path, fake_pyright("str"))
    assert result[0]["alerts"][0]["values"][0]["confirms"] is False


def test_pyright_proof_moves_parameter_value(tmp_path):
    unit = fixture_unit(tmp_path, 'def query(value):\n    cursor.execute(f"SELECT {value}")\n')
    origins = sql_value_origins.classify([unit], tmp_path)
    pyright = confirm_fixture(tmp_path, fake_pyright("Literal['users']"))
    result = sql_value_combine.combine([unit], origins, pyright, call_evidence())
    assert result["units"][0]["alerts"][0]["A"] is False
    assert result["units"][0]["alerts"][0]["P"] is True
    assert result["units"][0]["moved"] is True
    origins[0]["alerts"][0]["delivered"] = False
    result = sql_value_combine.combine([unit], origins, pyright, call_evidence())
    assert result["units"][0]["moved"] is False


def test_codeql_alert_never_c(tmp_path):
    unit = fixture_unit(tmp_path, 'def query():\n    cursor.execute(f"SELECT {42}")\n')
    origins = sql_value_origins.classify([unit], tmp_path)
    unit["alerts"][0]["tool"] = "codeql"
    result = sql_value_combine.combine([unit], origins, unconfirmed(origins), call_evidence())
    assert result["units"][0]["alerts"][0]["C"] is False
    assert result["units"][0]["alerts"][0]["why_not"]["C"] == ["no_codeql_result"]
    assert result["units"][0]["moved"] is False


def test_unit_moves_only_when_every_alert_proven(tmp_path):
    unit = fixture_unit(
        tmp_path, 'def query():\n    cursor.execute(f"SELECT {42}")\n', ("bandit", "semgrep")
    )
    origins = sql_value_origins.classify([unit], tmp_path)
    evidence = call_evidence() + [
        sql_value_combine.EvidenceResult(
            "st/cwe-89-py/sql-text-not-data", "sample.py", 1, 200, 3, 201
        )
    ]
    result = sql_value_combine.combine([unit], origins, unconfirmed(origins), evidence)
    assert result["units"][0]["moved"] is True
    assert result["totals"] == {
        "units": 1,
        "moved": 1,
        "moved_by_repository": {"synthetic": 1},
        "alerts_proven_by_source": {"C": 2, "A": 2, "P": 0},
        "alerts_proven_by_C_but_neither_A_nor_P": 0,
    }


def test_unit_with_one_unproven_alert_stays_out_of_d(tmp_path):
    unit = fixture_unit(
        tmp_path, 'def query():\n    cursor.execute(f"SELECT {42}")\n', ("bandit", "semgrep")
    )
    origins = sql_value_origins.classify([unit], tmp_path)
    result = sql_value_combine.combine([unit], origins, unconfirmed(origins), call_evidence())
    assert result["units"][0]["moved"] is False
    assert [alert["C"] for alert in result["units"][0]["alerts"]] == [False, True]


@pytest.mark.parametrize("failure", ["timeout", "invalid_json", "missing_diagnostics", "exit"])
def test_pyright_failure_raises(tmp_path, failure):
    def run(argv: list[str], cwd: Path, timeout: int) -> tuple[int, str]:
        if argv == ["pyright", "--version"]:
            return 0, "pyright 1.1.414"
        if failure == "timeout":
            raise subprocess.TimeoutExpired(argv, timeout)
        if failure == "exit":
            return 2, ""
        return 0, "{" if failure == "invalid_json" else "{}"

    with pytest.raises(sql_value_types.PyrightFailed):
        confirm_fixture(tmp_path, run)


def test_sarif_evidence_uses_relative_paths_and_line_spans():
    def result(rule: str, uri: str, region: dict[str, int]) -> dict[str, Any]:
        return {
            "ruleId": rule,
            "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": region}}
            ],
        }

    rule = "st/cwe-89-py/sql-call-not-data"
    sarif = {
        "runs": [
            {
                "results": [
                    result(rule, "folder/../sample%20file.py", {"startLine": 2}),
                    result(rule, "file:///sample.py", {"startLine": 2}),
                    result("other", "sample.py", {"startLine": 2}),
                ]
            }
        ]
    }
    assert sql_value_combine.results_from_sarif(sarif) == [
        sql_value_combine.EvidenceResult(rule, "sample file.py", 2, 1, 2, 1)
    ]


@pytest.mark.parametrize(
    ("tool", "rule", "first", "last", "proven"),
    [
        ("bandit", sql_value_combine.TEXT_RULE, 1, 2, True),
        ("bandit", sql_value_combine.TEXT_RULE, 2, 9, True),
        ("bandit", sql_value_combine.TEXT_RULE, 3, 9, False),
        ("bandit", sql_value_combine.CALL_RULE, 2, 2, False),
        ("semgrep", sql_value_combine.CALL_RULE, 1, 9, False),
        ("semgrep", sql_value_combine.CALL_RULE, 2, 9, True),
        ("semgrep", sql_value_combine.CALL_RULE, 4, 9, True),
        ("semgrep", sql_value_combine.CALL_RULE, 5, 9, False),
        ("semgrep", sql_value_combine.TEXT_RULE, 2, 2, False),
    ],
)
def test_evidence_matching_preserves_tool_specific_line_rules(
    tmp_path, tool, rule, first, last, proven
):
    unit = fixture_unit(tmp_path, 'def query():\n    cursor.execute(f"SELECT {42}")\n', (tool,))
    origins = sql_value_origins.classify([unit], tmp_path)
    unit["alerts"][0]["region"]["endLine"] = 4
    evidence = [sql_value_combine.EvidenceResult(rule, "./sample.py", first, 99, last, 100)]
    result = sql_value_combine.combine([unit], origins, unconfirmed(origins), evidence)
    assert result["units"][0]["alerts"][0]["C"] is proven
