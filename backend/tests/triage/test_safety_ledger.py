"""Reason ledger of the CWE-22 safety-evidence profile (path-traversal-v0.4): behaviour tests.

The alerts are synthetic: no stored scan has a location where the evidence query keeps only some
of the baseline's sources (0 of 3 114 stored locations), so the two-flow case is a behaviour test.
Each flow is one (sink, source) pair; a location is filtered only when every flow is refuted.
"""

from typing import Any

from app.triage import adjudicate as adj
from app.triage.safety_evidence import assess_with_evidence
from app.triage.safety_ledger import (
    LEDGER_VERSION,
    PARTIAL_DECISION,
    UNCOMPARED_DECISION,
    apply_ledger,
    source_keys,
)

SNAPSHOT = "s" * 64
BASE, EVIDENCE = "st/cwe-22/none", "st/cwe-22/all"
PROVENANCE = {"policy_id": "cwe22-safety-evidence", "policy_version": "0.2"}


def _source(line: int) -> dict[str, Any]:
    region = {"startLine": line, "startColumn": 5, "endLine": line, "endColumn": 12}
    return {
        "id": line,
        "physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": region},
    }


def _alert(raw_id: str, rule: str, line: int, sources: list[int] | None) -> dict[str, Any]:
    region = {"startLine": line, "startColumn": 6, "endLine": line, "endColumn": 24}
    raw: dict[str, Any] = {}
    if sources is not None:
        raw["relatedLocations"] = [_source(s) for s in sources]
    return {
        "raw_id": raw_id,
        "tool": "codeql",
        "rule_id": rule,
        "reported_path": "app.py",
        "reported_region": region,
        "message": "flow from source",
        "raw_result": raw,
    }


def _decide(findings: list[dict[str, Any]], *, complete: bool = True) -> dict[int, dict[str, Any]]:
    units, assessments = assess_with_evidence(
        findings,
        snapshot_sha256=SNAPSHOT,
        baseline_rule=BASE,
        evidence_rule=EVIDENCE,
        provenance=PROVENANCE,
    )
    result = apply_ledger(
        units, assessments, findings, baseline_rule=BASE, evidence_rule=EVIDENCE, complete=complete
    )
    lines: dict[str, int] = {}
    for unit in units:
        region = unit["reported_region"]
        assert region is not None
        lines[unit["unit_id"]] = int(str(region["startLine"]))
    return {lines[a["unit_id"]]: a for a in result}


def _flows(assessment: dict[str, Any]) -> list[tuple[int, str]]:
    (entry,) = assessment["adjudication"]["reasons"]
    return [(f["source"]["startLine"], f["status"]) for f in entry["flows"]]


def test_two_flows_to_one_sink_with_only_one_refuted_keep_the_location() -> None:
    decision = _decide([_alert("b", BASE, 2, [10, 20]), _alert("e", EVIDENCE, 2, [10])])[2]
    assert decision["disposition"] == "review"
    assert decision["priority"] == "P1"
    assert _flows(decision) == [(10, "open"), (20, "refuted")]
    (entry,) = decision["adjudication"]["reasons"]
    assert (entry["status"], entry["kept_because"]) == ("open", adj.FLOW_STILL_REPORTED)
    assert entry["flows"][0]["evidence_raw_ids"] == ["e"]
    assert decision["adjudication"]["version"] == LEDGER_VERSION


def test_every_flow_refuted_filters_the_location_as_before() -> None:
    decision = _decide([_alert("b", BASE, 3, [10, 20])])[3]
    assert (decision["disposition"], decision["priority"]) == ("filtered", "P4")
    assert _flows(decision) == [(10, "refuted"), (20, "refuted")]
    assert decision["adjudication"]["rules"] == [adj.CODEQL_SAFETY_EVIDENCE]
    assert decision["adjudication"]["evidence"][0]["refuted_raw_ids"] == ["b"]


def test_decisions_equal_assess_with_evidence_on_a_complete_mapped_run() -> None:
    findings = [
        _alert("b1", BASE, 2, [10, 20]),
        _alert("e1", EVIDENCE, 2, [10]),
        _alert("b2", BASE, 3, [10]),
        _alert("b3", BASE, 4, [10, 20]),
        _alert("e3", EVIDENCE, 4, [10, 20]),
    ]
    units, before = assess_with_evidence(
        findings,
        snapshot_sha256=SNAPSHOT,
        baseline_rule=BASE,
        evidence_rule=EVIDENCE,
        provenance=PROVENANCE,
    )
    after = apply_ledger(
        units, before, findings, baseline_rule=BASE, evidence_rule=EVIDENCE, complete=True
    )
    assert [(a["unit_id"], a["priority"], a["disposition"], a["decision_id"]) for a in before] == [
        (a["unit_id"], a["priority"], a["disposition"], a["decision_id"]) for a in after
    ]


def test_an_incomplete_run_keeps_every_location_unchecked() -> None:
    decision = _decide([_alert("b", BASE, 3, [10])], complete=False)[3]
    assert (decision["disposition"], decision["priority"]) == ("review", "U")
    assert decision["decision_id"] == PARTIAL_DECISION
    assert decision["adjudication"]["kept_because"] == [adj.RUN_INCOMPLETE]
    assert _flows(decision) == [(10, "not_checked")]


def test_a_location_without_a_region_is_kept_not_compared() -> None:
    findings = [_alert("b", BASE, 3, [10])]
    # A region without a usable span, as a result whose location CodeQL could not place.
    findings[0]["reported_region"] = {}
    units, assessments = assess_with_evidence(
        findings,
        snapshot_sha256=SNAPSHOT,
        baseline_rule=BASE,
        evidence_rule=EVIDENCE,
        provenance=PROVENANCE,
    )
    assert assessments[0]["disposition"] == "filtered"  # what v0.2 decides
    (decision,) = apply_ledger(
        units, assessments, findings, baseline_rule=BASE, evidence_rule=EVIDENCE, complete=True
    )
    assert (decision["disposition"], decision["decision_id"]) == ("review", UNCOMPARED_DECISION)
    assert decision["adjudication"]["kept_because"] == [adj.EVIDENCE_QUERY_MISMATCH]


def test_an_evidence_source_the_baseline_does_not_name_keeps_the_location() -> None:
    decision = _decide([_alert("b", BASE, 2, [10]), _alert("e", EVIDENCE, 2, [30])])[2]
    assert decision["disposition"] == "review"
    assert decision["adjudication"]["kept_because"] == [adj.EVIDENCE_QUERY_MISMATCH]


def test_flows_that_cannot_be_told_apart_stay_open() -> None:
    decision = _decide([_alert("b", BASE, 2, None), _alert("e", EVIDENCE, 2, None)])[2]
    (entry,) = decision["adjudication"]["reasons"]
    assert (entry["status"], entry["flows"]) == ("open", [])
    assert decision["disposition"] == "review"


def test_silence_of_the_evidence_query_refutes_flows_it_cannot_name() -> None:
    # The evidence query is the baseline plus barriers: reporting nothing at the sink removes every
    # flow to it, named or not. v0.2 filters the same location. (No stored alert lacks sources.)
    decision = _decide([_alert("b", BASE, 3, None)])[3]
    assert (decision["disposition"], decision["priority"]) == ("filtered", "P4")
    (entry,) = decision["adjudication"]["reasons"]
    assert (entry["status"], entry["refuted_by"], entry["flows"]) == (
        "refuted",
        adj.CODEQL_SAFETY_EVIDENCE,
        [],
    )


def test_sources_are_keyed_by_uri_and_full_region() -> None:
    alert = _alert("b", BASE, 2, [10, 10])
    keys = source_keys(alert)
    assert keys is not None and len(keys) == 1
    assert keys[0][0] == ("app.py", 10, 5, 10, 12)
    assert source_keys(_alert("b", BASE, 2, None)) is None
