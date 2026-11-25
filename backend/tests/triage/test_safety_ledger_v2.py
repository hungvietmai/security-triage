"""Ledger v2 of path-traversal-v0.5: a flow that cannot be named keeps its location (fix of D6).

Synthetic alerts (behaviour tests): no stored CWE-22 alert lacks sources (0 of 3 114), so the
missing-source cases exist only here. Every other case must decide exactly as ledger v1.
"""

from typing import Any

from app.triage import adjudicate as adj
from app.triage.safety_evidence import assess_with_evidence
from app.triage.safety_ledger import apply_ledger
from app.triage.safety_ledger_v2 import (
    BASELINE_SOURCES_MISSING,
    EVIDENCE_SOURCES_MISSING,
    LEDGER_VERSION,
    SOURCES_UNKNOWN_DECISION,
    apply_ledger_v2,
)

SNAPSHOT = "s" * 64
BASE, EVIDENCE = "st/cwe-22/none", "st/cwe-22/all"
PROVENANCE = {"policy_id": "cwe22-safety-evidence", "policy_version": "0.2"}


def _alert(raw_id: str, rule: str, line: int, sources: list[int] | None) -> dict[str, Any]:
    raw: dict[str, Any] = {}
    if sources is not None:
        raw["relatedLocations"] = [
            {
                "id": s,
                "physicalLocation": {
                    "artifactLocation": {"uri": "app.py"},
                    "region": {"startLine": s, "startColumn": 5, "endLine": s, "endColumn": 12},
                },
            }
            for s in sources
        ]
    return {
        "raw_id": raw_id,
        "tool": "codeql",
        "rule_id": rule,
        "reported_path": "app.py",
        "reported_region": {"startLine": line, "startColumn": 6, "endLine": line, "endColumn": 24},
        "message": "flow from source",
        "raw_result": raw,
    }


def _decide(
    findings: list[dict[str, Any]], *, complete: bool = True, v2: bool = True
) -> dict[int, dict[str, Any]]:
    units, assessments = assess_with_evidence(
        findings,
        snapshot_sha256=SNAPSHOT,
        baseline_rule=BASE,
        evidence_rule=EVIDENCE,
        provenance=PROVENANCE,
    )
    ledger = apply_ledger_v2 if v2 else apply_ledger
    decided = ledger(
        units, assessments, findings, baseline_rule=BASE, evidence_rule=EVIDENCE, complete=complete
    )
    lines: dict[str, int] = {}
    for unit in units:
        region = unit["reported_region"]
        assert region is not None
        lines[unit["unit_id"]] = int(str(region["startLine"]))
    return {lines[a["unit_id"]]: a for a in decided}


def test_an_alert_without_sources_is_kept_even_when_the_evidence_query_is_silent() -> None:
    findings = [_alert("b", BASE, 3, None)]
    assert _decide(findings, v2=False)[3]["disposition"] == "filtered"  # v0.4 (D6)
    decision = _decide(findings)[3]
    assert (decision["disposition"], decision["priority"]) == ("review", "P1")
    assert decision["decision_id"] == SOURCES_UNKNOWN_DECISION
    assert decision["adjudication"]["version"] == LEDGER_VERSION
    assert decision["adjudication"]["kept_because"] == [adj.NO_EVIDENCE]
    (entry,) = decision["adjudication"]["reasons"]
    assert (entry["raw_id"], entry["status"], entry["kept_because"]) == (
        "b",
        "not_checked",
        BASELINE_SOURCES_MISSING,
    )
    assert "b" in decision["reason"]


def test_an_alert_without_sources_still_reported_is_kept_not_checked() -> None:
    decision = _decide([_alert("b", BASE, 2, None), _alert("e", EVIDENCE, 2, [10])])[2]
    assert decision["disposition"] == "review"
    (entry,) = decision["adjudication"]["reasons"]
    assert (entry["status"], entry["kept_because"]) == ("not_checked", BASELINE_SOURCES_MISSING)


def test_an_evidence_result_without_sources_leaves_every_flow_unchecked() -> None:
    decision = _decide([_alert("b", BASE, 2, [10, 20]), _alert("e", EVIDENCE, 2, None)])[2]
    assert (decision["disposition"], decision["decision_id"]) == (
        "review",
        SOURCES_UNKNOWN_DECISION,
    )
    (entry,) = decision["adjudication"]["reasons"]
    assert entry["kept_because"] == EVIDENCE_SOURCES_MISSING
    assert [(f["source"]["startLine"], f["status"]) for f in entry["flows"]] == [
        (10, "not_checked"),
        (20, "not_checked"),
    ]


def test_a_location_with_several_flows_decides_as_ledger_v1() -> None:
    findings = [
        _alert("b1", BASE, 2, [10, 20]),
        _alert("e1", EVIDENCE, 2, [10]),
        _alert("b2", BASE, 3, [10, 20]),
        _alert("b3", BASE, 4, [10, 20]),
        _alert("e3", EVIDENCE, 4, [10, 20]),
    ]
    old, new = _decide(findings, v2=False), _decide(findings)
    for line in (2, 3, 4):
        assert (new[line]["priority"], new[line]["disposition"], new[line]["decision_id"]) == (
            old[line]["priority"],
            old[line]["disposition"],
            old[line]["decision_id"],
        )
        assert new[line]["adjudication"]["reasons"] == old[line]["adjudication"]["reasons"]
    (entry,) = new[2]["adjudication"]["reasons"]
    assert [(f["source"]["startLine"], f["status"]) for f in entry["flows"]] == [
        (10, "open"),
        (20, "refuted"),
    ]
    assert new[3]["disposition"] == "filtered"


def test_an_incomplete_run_keeps_its_own_reason_even_without_sources() -> None:
    decision = _decide([_alert("b", BASE, 3, None)], complete=False)[3]
    assert (decision["disposition"], decision["priority"]) == ("review", "U")
    assert decision["adjudication"]["kept_because"] == [adj.RUN_INCOMPLETE]
    assert decision["adjudication"]["version"] == LEDGER_VERSION
