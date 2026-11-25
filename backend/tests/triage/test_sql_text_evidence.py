"""`adjudicate_sql_texts` (rule G10): the conditions a scan-level test does not reach clearly.

The scan tests (tests/workflows/scans/test_sql_text_rule.py) cover the usual outcomes. Here: a unit
with several alerts is filtered only when every one of them is proven and confirmed, an alert whose
source cannot be read or parsed keeps its unit, and the order of units and assessments is checked.
"""

from typing import Any

import pytest

from app.triage.sql_text_evidence import (
    FILTERED_DECISION,
    TEXT_NOT_CONFIRMED,
    TEXT_NOT_PROVEN,
    adjudicate_sql_texts,
)

CONTROL, EVIDENCE = "st/cwe-89-py/sql-text-examined", "st/cwe-89-py/sql-text-not-data"
FIRST = "'SELECT * FROM t LIMIT %d' % n"
SECOND = "'SELECT * FROM t WHERE a = %d' % m"
SOURCE = f"def f(cur, n, m, name):\n    cur.execute({FIRST})\n    cur.execute({SECOND})\n"


def _region(line: int, text: str) -> dict[str, int]:
    column = SOURCE.splitlines()[line - 1].index(text) + 1
    return {
        "startLine": line,
        "startColumn": column,
        "endLine": line,
        "endColumn": column + len(text),
    }


REGIONS = {"b:0": _region(2, FIRST), "b:1": _region(3, SECOND)}


def _alert(raw_id: str, rule: str = "B608", region: dict[str, int] | None = None) -> dict[str, Any]:
    return {
        "raw_id": raw_id,
        "tool": "bandit",
        "rule_id": rule,
        "reported_path": "db.py",
        "reported_region": region or REGIONS[raw_id],
        "message": "alert",
    }


def _unit(raw_ids: list[str], path: str = "db.py") -> tuple[dict[str, Any], dict[str, Any]]:
    unit = {
        "unit_id": "+".join(raw_ids),
        "path": path,
        "reported_region": REGIONS[raw_ids[0]],
        "raw_finding_ids": raw_ids,
        "tools": ["bandit"],
    }
    assessment = {
        "unit_id": unit["unit_id"],
        "reason": "Bandit báo SQL injection tại vị trí này. Chưa có điều kiện gạn.",
        "predicate_values": {"detected": True},
        "disposition": "review",
        "decision_id": "K10_DETECTED_KEPT",
        "finding_evidence": [{"raw_id": raw_id, "canonical_rule_id": "B608"} for raw_id in raw_ids],
    }
    return unit, assessment


def _evidence(confirmed: list[str]) -> list[dict[str, Any]]:
    found = [{**_alert(raw_id, CONTROL), "raw_id": f"c:{raw_id}"} for raw_id in REGIONS]
    return found + [{**_alert(raw_id, EVIDENCE), "raw_id": f"e:{raw_id}"} for raw_id in confirmed]


def _decide(
    raw_ids: list[str], confirmed: list[str], sources: dict[str, str] | None = None, **unit: Any
) -> dict[str, Any]:
    one, assessment = _unit(raw_ids, **unit)
    return adjudicate_sql_texts(
        [one],
        [assessment],
        findings=[_alert(raw_id) for raw_id in REGIONS],
        evidence_findings=_evidence(confirmed),
        evidence_status="completed",
        complete=True,
        sources={"db.py": SOURCE} if sources is None else sources,
        rule="G10_SQL_TEXT_NOT_DATA",
        control_rule=CONTROL,
        evidence_rule=EVIDENCE,
        filterable_rules=("B608",),
        query_sha256={"queries/SqlTextNotData.ql": "0" * 64},
        evidence_pass="codeql-evidence-sql-injection",
        replaced_reason=" Chưa có điều kiện gạn.",
    )[0]


def test_a_unit_with_two_alerts_is_filtered_when_both_are_proven_and_confirmed():
    decided = _decide(["b:0", "b:1"], ["b:0", "b:1"])
    assert (decided["disposition"], decided["decision_id"]) == ("filtered", FILTERED_DECISION)
    evidence = decided["adjudication"]["evidence"][0]
    assert evidence["evidence_raw_ids"] == ["e:b:0", "e:b:1"]
    assert evidence["refuted_raw_ids"] == ["b:0", "b:1"]
    assert [entry["proof"]["reason"] for entry in evidence["proofs"]] == ["values_not_data"] * 2
    assert "Chưa có điều kiện gạn" not in decided["reason"]


def test_one_unconfirmed_alert_keeps_the_whole_unit():
    decided = _decide(["b:0", "b:1"], ["b:0"])
    assert decided["disposition"] == "review"
    assert decided["adjudication"]["kept_because"] == [TEXT_NOT_CONFIRMED]
    assert decided["predicate_values"]["proven_by_evidence_query"] is False
    assert decided["predicate_values"]["sql_text_proven"] is True


@pytest.mark.parametrize(
    ("sources", "path", "why"),
    [
        ({}, "db.py", "source_not_read"),
        ({"db.py": "def f(:\n"}, "db.py", "source_unparsable"),
        ({"db.py": SOURCE}, None, "source_not_read"),
    ],
)
def test_a_source_that_cannot_be_read_keeps_the_unit(sources, path, why):
    decided = _decide(["b:0"], ["b:0"], sources, path=path)
    assert decided["adjudication"]["kept_because"] == [TEXT_NOT_PROVEN]
    assert decided["adjudication"]["examined"]["proofs"][0]["not_proven"] == why


def test_an_alert_without_a_line_keeps_the_unit():
    one, assessment = _unit(["b:0"])
    decided = adjudicate_sql_texts(
        [one],
        [assessment],
        findings=[_alert("b:0", region={"startColumn": 5})],
        evidence_findings=_evidence(["b:0"]),
        evidence_status="completed",
        complete=True,
        sources={"db.py": SOURCE},
        rule="G10_SQL_TEXT_NOT_DATA",
        control_rule=CONTROL,
        evidence_rule=EVIDENCE,
        filterable_rules=("B608",),
        query_sha256={},
        evidence_pass="codeql-evidence-sql-injection",
    )[0]
    assert decided["adjudication"]["kept_because"] == [TEXT_NOT_PROVEN]
    proofs = decided["adjudication"]["examined"]["proofs"]
    assert proofs[0]["not_proven"] == "alert_without_a_line"


def test_units_and_assessments_must_be_in_the_same_order():
    first, first_assessment = _unit(["b:0"])
    second, second_assessment = _unit(["b:1"])
    with pytest.raises(ValueError, match="same order"):
        adjudicate_sql_texts(
            [first, second],
            [second_assessment, first_assessment],
            findings=[_alert(raw_id) for raw_id in REGIONS],
            evidence_findings=[],
            evidence_status="completed",
            complete=True,
            sources={"db.py": SOURCE},
            rule="G10_SQL_TEXT_NOT_DATA",
            control_rule=CONTROL,
            evidence_rule=EVIDENCE,
            filterable_rules=("B608",),
            query_sha256={},
            evidence_pass="codeql-evidence-sql-injection",
        )
