"""Carry the pinned CWE-22 location ledger onto merged detection units; no I/O."""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from typing import Any, cast

from app.triage.adjudicate import (
    CODEQL_SAFETY_EVIDENCE,
    FILTERED,
    REASON_NOT_CHECKED,
    REVIEW,
    RUN_INCOMPLETE,
)
from app.triage.safety_evidence import HIDDEN, assess_with_evidence
from app.triage.safety_ledger_v2 import apply_ledger_v2

VERSION = "path-barrier-units-v1"
UNIT_KEPT = "EV_KEPT_UNIT_NOT_FULLY_REFUTED"
OTHER_ALERT_OPEN = "another_alert_in_the_unit_has_no_evidence_rule"
OTHER_LOCATION_KEPT = "another_location_of_the_unit_is_kept"
NO_EVIDENCE_RULE = "no_evidence_rule_for_this_alert"
# The file did not parse, so no call was located in it and alerts of other tools at the same
# call may sit in other units: nothing in that file is filtered.
CALLS_NOT_LOCATED = "calls_of_the_file_were_not_located"

_REASON_OTHER_ALERT = (
    "Bằng chứng barrier đã bác bỏ luồng CodeQL, nhưng cảnh báo của luật hoặc công cụ khác "
    "trong cùng lời gọi chưa có quy tắc bằng chứng, nên mục được giữ để rà soát."
)
_REASON_UNCHECKED_ALERT = (
    "Cảnh báo của luật hoặc công cụ khác trong cùng lời gọi chưa có quy tắc bằng chứng, "
    "nên mục được giữ để rà soát."
)
_REASON_OTHER_LOCATION = (
    "Một vị trí khác trong cùng lời gọi chưa được bác bỏ, nên cả mục được giữ để rà soát."
)


def adjudicate_barrier_units(
    units: Sequence[Mapping[str, Any]],
    assessments: Sequence[Mapping[str, Any]],
    *,
    findings: Sequence[Mapping[str, Any]],
    snapshot_sha256: str,
    baseline_rule: str,
    evidence_rule: str,
    complete: bool,
    provenance: Mapping[str, str],
    unlocated_files: Collection[str] = (),
) -> list[dict[str, Any]]:
    """Filter a unit only when the location ledger refutes all its baseline flows.

    `unlocated_files` are the files whose calls the locator could not read; a unit in one of
    them is kept whatever the ledger says.
    """
    pack = [f for f in findings if f["rule_id"] in (baseline_rule, evidence_rule)]
    location_units, location_assessments = assess_with_evidence(
        pack,
        snapshot_sha256=snapshot_sha256,
        baseline_rule=baseline_rule,
        evidence_rule=evidence_rule,
        provenance=provenance,
    )
    ledger = apply_ledger_v2(
        location_units,
        location_assessments,
        pack,
        baseline_rule=baseline_rule,
        evidence_rule=evidence_rule,
        complete=complete,
    )
    by_raw = {f["raw_id"]: f for f in findings}
    by_unit = {unit["unit_id"]: unit for unit in units}
    ledger_by_id = {a["unit_id"]: a for a in ledger}
    location_by_id = {unit["unit_id"]: unit for unit in location_units}
    location_of = {
        raw_id: unit["unit_id"]
        for unit in location_units
        for raw_id in unit["raw_finding_ids"]
        if by_raw[raw_id]["rule_id"] == baseline_rule
    }
    result: list[dict[str, Any]] = []
    for assessment in assessments:
        unit = by_unit[assessment["unit_id"]]
        reported = [by_raw[raw_id] for raw_id in unit["raw_finding_ids"]]
        baseline = [f for f in reported if f["rule_id"] == baseline_rule]
        if not baseline:
            # The public result type is a dict; preserve the caller's object on this path.
            result.append(cast(dict[str, Any], assessment))
            continue
        others = [f for f in reported if f["rule_id"] not in (baseline_rule, evidence_rule)]
        location_ids = list(dict.fromkeys(location_of[f["raw_id"]] for f in baseline))
        locations = [ledger_by_id[key] for key in location_ids]
        all_refuted = all(a["disposition"] == FILTERED for a in locations)
        located = unit.get("path") not in unlocated_files
        filtered = complete and located and not others and all_refuted
        kept_because = list(
            dict.fromkeys(code for a in locations for code in a["adjudication"]["kept_because"])
        )
        if others:
            kept_because.append(OTHER_ALERT_OPEN)
        if len(locations) > 1 and not all_refuted:
            kept_because.append(OTHER_LOCATION_KEPT)
        if not complete and RUN_INCOMPLETE not in kept_because:
            kept_because.append(RUN_INCOMPLETE)
        if not located:
            kept_because.append(CALLS_NOT_LOCATED)
        reason = " ".join(dict.fromkeys(str(a["reason"]) for a in locations))
        if others:
            reason += " " + (_REASON_OTHER_ALERT if all_refuted else _REASON_UNCHECKED_ALERT)
        if OTHER_LOCATION_KEPT in kept_because:
            reason += " " + _REASON_OTHER_LOCATION
        priority = (
            "P4"
            if filtered
            else "P1"
            if any(a["priority"] == "P1" for a in locations)
            else assessment["priority"]
        )
        decision = (
            HIDDEN
            if filtered
            else locations[0]["decision_id"]
            if len(locations) == 1 and not others
            else UNIT_KEPT
        )
        entries = [entry for a in locations for entry in a["adjudication"]["reasons"]]
        entries.extend(
            {
                "raw_id": f["raw_id"],
                "tool": f["tool"],
                "rule_id": f["rule_id"],
                "claim_family": "flow" if f["tool"] == "codeql" else None,
                "argument_role": unit.get("argument_role"),
                "status": REASON_NOT_CHECKED,
                "refuted_by": None,
                "kept_because": NO_EVIDENCE_RULE,
                "flows": [],
                "evidence_raw_ids": [],
            }
            for f in others
        )
        location_records = []
        for key, location in zip(location_ids, locations, strict=True):
            original = location_by_id[key]
            location_records.append(
                {
                    "path": original["path"],
                    "region": original["sink_span"],
                    "decision_id": location["decision_id"],
                    "disposition": location["disposition"],
                    "priority": location["priority"],
                    "raw_ids": [
                        raw_id
                        for raw_id in original["raw_finding_ids"]
                        if by_raw[raw_id]["rule_id"] == baseline_rule
                    ],
                }
            )
        result.append(
            {
                **assessment,
                "priority": priority,
                "disposition": FILTERED if filtered else REVIEW,
                "decision_id": decision,
                "candidate": {**assessment["candidate"], "priority": priority},
                "reason": reason,
                "predicate_values": {
                    **assessment["predicate_values"],
                    "baseline_alert": True,
                    "removed_by_safety_evidence": filtered,
                },
                "adjudication": {
                    "version": VERSION,
                    "status": "filtered" if filtered else "kept",
                    "rule": CODEQL_SAFETY_EVIDENCE if filtered else None,
                    "rules": [CODEQL_SAFETY_EVIDENCE] if filtered else [],
                    "kept_because": kept_because,
                    "reason": reason,
                    "evidence": [e for a in locations for e in a["adjudication"]["evidence"]],
                    "reasons": entries,
                    "locations": location_records,
                },
            }
        )
    return result


def lost_against_locations(assessments: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    """Count ledger-filtered locations retained by a merged unit, with alert precedence."""
    counts = {
        "locations": 0,
        "filtered_by_ledger": 0,
        "in_filtered_units": 0,
        "kept_other_alert": 0,
        "kept_other_location": 0,
    }
    for assessment in assessments:
        record = assessment.get("adjudication") or {}
        for location in record.get("locations", []):
            counts["locations"] += 1
            if location["disposition"] == FILTERED:
                counts["filtered_by_ledger"] += 1
                if assessment["disposition"] == FILTERED:
                    counts["in_filtered_units"] += 1
                elif OTHER_ALERT_OPEN in record["kept_because"]:
                    counts["kept_other_alert"] += 1
                elif OTHER_LOCATION_KEPT in record["kept_because"]:
                    counts["kept_other_location"] += 1
    return counts
