"""Synthetic call-site workflows for the CWE-22 merged-unit barrier rule."""

from __future__ import annotations

from collections.abc import Sequence
from copy import deepcopy
from typing import Any

import pytest

from app.triage.adjudicate import (
    CODEQL_SAFETY_EVIDENCE,
    FILTERED,
    REASON_NOT_CHECKED,
    REASON_REFUTED,
    REVIEW,
    RUN_INCOMPLETE,
)
from app.triage.path_barrier_units import (
    NO_EVIDENCE_RULE,
    OTHER_ALERT_OPEN,
    OTHER_LOCATION_KEPT,
    UNIT_KEPT,
    VERSION,
    adjudicate_barrier_units,
    lost_against_locations,
)
from app.triage.reconcile import ReconciledUnit
from app.triage.safety_evidence import HIDDEN, assess_with_evidence
from app.triage.safety_ledger_v2 import apply_ledger_v2
from app.workflows.scans import call_sites, detection

SNAPSHOT = "s" * 64
BASE, EVIDENCE = "st/cwe-22/none", "st/cwe-22/all"
LOCATOR = "path-call-site-v1"
PROVENANCE = {"policy_id": "path-barrier-test", "policy_version": "1"}
OTHER_RULES = [("semgrep", "path-traversal"), ("bandit", "B202"), ("codeql", "py/tarslip")]
SOURCE = (
    "import shutil\n"
    "open(first)\n"
    "shutil.copyfile(first, second)\n"
    "open(third)\n"
    "shutil.copyfile(third, fourth)\n"
    "open(fifth)\n"
)


def _alert(
    raw_id: str,
    rule: str = BASE,
    *,
    tool: str = "codeql",
    line: int = 2,
    token: str = "first",
    sources: Sequence[int] | None = (10,),
) -> dict[str, Any]:
    column = SOURCE.splitlines()[line - 1].index(token) + 1
    finding: dict[str, Any] = {
        "raw_id": raw_id,
        "tool": tool,
        "rule_id": rule,
        "reported_path": "app.py",
        "reported_region": {
            "startLine": line,
            "startColumn": column,
            "endLine": line,
            "endColumn": column + len(token),
        },
        "reported_cwes": ["CWE-22"],
        "message": "synthetic path alert",
        "snapshot_sha256": SNAPSHOT,
    }
    if rule in (BASE, EVIDENCE):
        finding["raw_result"] = (
            {
                "relatedLocations": [
                    {
                        "id": source,
                        "physicalLocation": {
                            "artifactLocation": {"uri": "app.py"},
                            "region": {
                                "startLine": source,
                                "startColumn": 1,
                                "endLine": source,
                                "endColumn": 5,
                            },
                        },
                    }
                    for source in sources
                ]
            }
            if sources is not None
            else {}
        )
    return finding


def _merged(
    findings: list[dict[str, Any]], *, complete: bool = True
) -> tuple[list[ReconciledUnit], list[dict[str, Any]]]:
    sites = call_sites.locate_call_sites("app.py", SOURCE, locator=LOCATOR)
    return detection.keep_detected_v2(
        findings,
        snapshot_sha256=SNAPSHOT,
        family="path-traversal",
        rules={f["rule_id"]: ["CWE-22"] for f in findings},
        canonical_of=lambda f: f["rule_id"],
        sites=sites,
        priority="U",
        complete=complete,
        provenance=PROVENANCE,
        locator=LOCATOR,
        wording=detection.CALL_SITE_WORDING[LOCATOR],
    )


def _location_ledger(
    findings: list[dict[str, Any]], *, complete: bool
) -> dict[str, dict[str, Any]]:
    pack = [f for f in findings if f["rule_id"] in (BASE, EVIDENCE)]
    units, assessments = assess_with_evidence(
        pack,
        snapshot_sha256=SNAPSHOT,
        baseline_rule=BASE,
        evidence_rule=EVIDENCE,
        provenance=PROVENANCE,
    )
    ledger = apply_ledger_v2(
        units, assessments, pack, baseline_rule=BASE, evidence_rule=EVIDENCE, complete=complete
    )
    by_unit = {a["unit_id"]: a for a in ledger}
    baseline_ids = {f["raw_id"] for f in pack if f["rule_id"] == BASE}
    return {
        raw_id: by_unit[unit["unit_id"]]
        for unit in units
        for raw_id in unit["raw_finding_ids"]
        if raw_id in baseline_ids
    }


def _run(
    findings: list[dict[str, Any]], *, complete: bool = True
) -> tuple[list[ReconciledUnit], list[dict[str, Any]], list[dict[str, Any]]]:
    units, assessments = _merged(findings, complete=complete)
    before = deepcopy((units, assessments, findings))
    decided = adjudicate_barrier_units(
        units,
        assessments,
        findings=findings,
        snapshot_sha256=SNAPSHOT,
        baseline_rule=BASE,
        evidence_rule=EVIDENCE,
        complete=complete,
        provenance=PROVENANCE,
    )
    assert (units, assessments, findings) == before
    ledger = _location_ledger(findings, complete=complete)
    by_unit = {unit["unit_id"]: unit for unit in units}
    # A1 is checked against an independent ledger computation for every successful case.
    for assessment in decided:
        if assessment["disposition"] == FILTERED:
            raw_ids = by_unit[assessment["unit_id"]]["raw_finding_ids"]
            baseline_ids = [raw_id for raw_id in raw_ids if raw_id in ledger]
            assert baseline_ids
            assert all(ledger[raw_id]["disposition"] == FILTERED for raw_id in baseline_ids)
    if not complete:
        assert all(a["disposition"] != FILTERED for a in decided)
    return units, assessments, decided


@pytest.mark.parametrize(
    "variant",
    ["refuted", "reported", "baseline_unnamed", "evidence_unnamed", "new_source", "incomplete"],
)
def test_one_codeql_location_equals_the_pinned_ledger(variant: str) -> None:
    complete = variant != "incomplete"
    findings = [_alert("base", sources=None if variant == "baseline_unnamed" else [10])]
    if variant in ("reported", "evidence_unnamed", "new_source"):
        sources = None if variant == "evidence_unnamed" else [20 if variant == "new_source" else 10]
        findings.append(_alert("evidence", EVIDENCE, sources=sources))
    units, original, decided = _run(findings, complete=complete)
    assert len(units) == 1
    (actual,) = decided
    expected = _location_ledger(findings, complete=complete)["base"]
    for key in ("disposition", "priority", "decision_id", "reason"):
        assert actual[key] == expected[key]
    assert actual["adjudication"]["reasons"] == expected["adjudication"]["reasons"]
    assert actual["adjudication"]["kept_because"] == expected["adjudication"]["kept_because"]
    assert actual["candidate"]["priority"] == actual["priority"]
    assert actual["predicate_values"]["baseline_alert"] is True
    assert actual["predicate_values"]["removed_by_safety_evidence"] == (variant == "refuted")
    assert actual["adjudication"]["version"] == VERSION
    for key in (
        "finding_evidence",
        "tools",
        "unknown_fields",
        "matched_conditions",
        *PROVENANCE,
    ):
        assert actual[key] == original[0][key]
    for key, value in original[0]["predicate_values"].items():
        assert actual["predicate_values"][key] == value
    if variant == "refuted":
        assert (actual["disposition"], actual["priority"], actual["decision_id"]) == (
            FILTERED,
            "P4",
            HIDDEN,
        )
        assert actual["adjudication"]["rules"] == [CODEQL_SAFETY_EVIDENCE]


@pytest.mark.parametrize(("tool", "rule"), OTHER_RULES)
@pytest.mark.parametrize("complete", [True, False])
def test_another_alert_in_the_open_call_keeps_the_unit(
    tool: str, rule: str, complete: bool
) -> None:
    findings = [_alert("base"), _alert("other", rule, tool=tool, token="open(first)")]
    units, _, decided = _run(findings, complete=complete)
    assert len(units) == 1
    (actual,) = decided
    assert actual["disposition"] == REVIEW
    assert actual["decision_id"] == UNIT_KEPT
    assert actual["priority"] == actual["candidate"]["priority"] == "U"
    assert OTHER_ALERT_OPEN in actual["adjudication"]["kept_because"]
    assert actual["adjudication"]["rules"] == []
    assert actual["adjudication"]["rule"] is None
    baseline, other = actual["adjudication"]["reasons"]
    assert baseline["status"] == (REASON_REFUTED if complete else REASON_NOT_CHECKED)
    assert other == {
        "raw_id": "other",
        "tool": tool,
        "rule_id": rule,
        "claim_family": "flow" if tool == "codeql" else None,
        "argument_role": None,
        "status": REASON_NOT_CHECKED,
        "refuted_by": None,
        "kept_because": NO_EVIDENCE_RULE,
        "flows": [],
        "evidence_raw_ids": [],
    }
    if complete:
        assert "bác bỏ luồng CodeQL" in actual["reason"]
        assert actual["adjudication"]["evidence"]
    else:
        assert actual["adjudication"]["kept_because"].count(RUN_INCOMPLETE) == 1


@pytest.mark.parametrize("second_kept", [False, True])
@pytest.mark.parametrize("complete", [True, False])
def test_two_path_arguments_share_one_copyfile_unit(second_kept: bool, complete: bool) -> None:
    findings = [_alert("first", line=3), _alert("second", line=3, token="second")]
    if second_kept:
        findings.append(_alert("evidence", EVIDENCE, line=3, token="second"))
    units, _, decided = _run(findings, complete=complete)
    assert len(units) == 1
    (actual,) = decided
    filtered = complete and not second_kept
    assert actual["disposition"] == (FILTERED if filtered else REVIEW)
    assert actual["priority"] == ("P4" if filtered else "P1" if complete else "U")
    assert actual["decision_id"] == (HIDDEN if filtered else UNIT_KEPT)
    record = actual["adjudication"]
    assert (OTHER_LOCATION_KEPT in record["kept_because"]) == (not filtered)
    assert [location["raw_ids"] for location in record["locations"]] == [["first"], ["second"]]
    assert [entry["raw_id"] for entry in record["reasons"]] == ["first", "second"]
    if filtered:
        assert len(record["evidence"]) == 2


@pytest.mark.parametrize(("tool", "rule"), OTHER_RULES)
@pytest.mark.parametrize("complete", [True, False])
def test_units_without_baseline_alerts_keep_the_same_assessment(
    tool: str, rule: str, complete: bool
) -> None:
    _, original, decided = _run([_alert("other", rule, tool=tool)], complete=complete)
    assert decided[0] is original[0]
    assert lost_against_locations(decided) == {
        "locations": 0,
        "filtered_by_ledger": 0,
        "in_filtered_units": 0,
        "kept_other_alert": 0,
        "kept_other_location": 0,
    }


def test_an_evidence_location_outside_the_baseline_raises() -> None:
    findings = [_alert("base"), _alert("outside", EVIDENCE, line=4, token="third")]
    with pytest.raises(ValueError, match="outside the baseline"):
        _run(findings)


def test_duplicate_baseline_alerts_count_as_one_location() -> None:
    _, _, decided = _run([_alert("first"), _alert("duplicate")])
    (actual,) = decided
    assert actual["disposition"] == FILTERED
    (location,) = actual["adjudication"]["locations"]
    assert location["raw_ids"] == ["first", "duplicate"]
    assert lost_against_locations(decided)["locations"] == 1


def test_mixed_result_counts_losses_and_preserves_assessment_order() -> None:
    findings = [
        _alert("filtered"),
        _alert("other-first", line=3),
        _alert("other-second", line=3, token="second"),
        _alert("other-evidence", EVIDENCE, line=3, token="second"),
        _alert("semgrep", "path-traversal", tool="semgrep", line=3),
        _alert("unnamed", line=4, token="third", sources=None),
        _alert("copy-first", line=5, token="third"),
        _alert("copy-second", line=5, token="fourth"),
        _alert("copy-evidence", EVIDENCE, line=5, token="fourth"),
        _alert("bandit-only", "B202", tool="bandit", line=6, token="fifth"),
    ]
    units, original, decided = _run(findings)
    assert lost_against_locations(decided) == {
        "locations": 6,
        "filtered_by_ledger": 3,
        "in_filtered_units": 1,
        "kept_other_alert": 1,
        "kept_other_location": 1,
    }
    # Both reasons apply to copyfile on line 3; its filtered location counts only as another alert.
    assert {OTHER_ALERT_OPEN, OTHER_LOCATION_KEPT} <= set(
        decided[1]["adjudication"]["kept_because"]
    )
    assert decided[1]["priority"] == "P1"
    assert decided[-1] is original[-1]
    reversed_result = adjudicate_barrier_units(
        units,
        original[::-1],
        findings=findings,
        snapshot_sha256=SNAPSHOT,
        baseline_rule=BASE,
        evidence_rule=EVIDENCE,
        complete=True,
        provenance=PROVENANCE,
    )
    assert reversed_result == decided[::-1]


def test_empty_run_has_no_units_or_losses() -> None:
    _, _, decided = _run([])
    assert decided == []
    assert not any(lost_against_locations(decided).values())


def test_a_unit_in_a_file_without_located_calls_is_kept() -> None:
    findings = [_alert("base:1")]
    units, assessments = _merged(findings)
    kept = adjudicate_barrier_units(
        units,
        assessments,
        findings=findings,
        snapshot_sha256=SNAPSHOT,
        baseline_rule=BASE,
        evidence_rule=EVIDENCE,
        complete=True,
        provenance=PROVENANCE,
        unlocated_files=["app.py"],
    )
    assert [a["disposition"] for a in kept] == [REVIEW]
    assert "calls_of_the_file_were_not_located" in kept[0]["adjudication"]["kept_because"]
    filtered = adjudicate_barrier_units(
        units,
        assessments,
        findings=findings,
        snapshot_sha256=SNAPSHOT,
        baseline_rule=BASE,
        evidence_rule=EVIDENCE,
        complete=True,
        provenance=PROVENANCE,
        unlocated_files=["other.py"],
    )
    assert [a["disposition"] for a in filtered] == [FILTERED]


def test_an_evidence_result_the_ledger_cannot_place_fails_the_adjudication() -> None:
    """An evidence result whose region has no column is not at its baseline's location: the pinned
    comparison refuses it and the member's run fails, so nothing is filtered on a broken one."""
    baseline, evidence = _alert("base:1"), _alert("evidence:1", EVIDENCE)
    del evidence["reported_region"]["startColumn"]
    findings = [baseline, evidence]
    units, assessments = _merged(findings)
    with pytest.raises(ValueError, match="outside the baseline"):
        adjudicate_barrier_units(
            units,
            assessments,
            findings=findings,
            snapshot_sha256=SNAPSHOT,
            baseline_rule=BASE,
            evidence_rule=EVIDENCE,
            complete=True,
            provenance=PROVENANCE,
        )
