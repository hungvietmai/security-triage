"""Reason ledger for the CWE-22 safety-evidence profile (path-traversal-v0.4); no I/O.

`assess_with_evidence` decides per reported location: a location the evidence query no longer
reports is hidden (P4, filtered), any other stays at P1. The ledger keeps that rule and records
why, per baseline alert and per flow. The pack's queries are `@kind problem` and select one row
per (source, sink) pair; CodeQL folds the rows of one sink into one result whose
`relatedLocations` are its sources. A flow is therefore one (sink, source) pair, its source keyed
by URI and full region.

- A flow is refuted when the evidence query no longer reports it: either nothing at the location,
  or the location without that source. It is open when the evidence query still reports it.
- A location is filtered only when every flow of every baseline alert there is refuted. That is
  exactly when the evidence query reports nothing there, so on a complete, mapped run the
  decision equals `assess_with_evidence`'s; the ledger only adds the why.
- The location is kept, and the ledger says why, when the comparison cannot be trusted: the run
  is incomplete, the location has no source region to compare, an alert names no source, or the
  evidence query reports a source the baseline does not.

The ledger entries use the keys of the CWE-78 ledger (`app.triage.adjudicate`), so the SARIF
export and the unit sheet read both the same way.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from app.triage.adjudicate import (
    CODEQL_SAFETY_EVIDENCE,
    EVIDENCE_QUERY_MISMATCH,
    FILTERED,
    FLOW_STILL_REPORTED,
    NO_EVIDENCE,
    REASON_NOT_CHECKED,
    REASON_OPEN,
    REASON_REFUTED,
    REVIEW,
    RUN_INCOMPLETE,
)
from app.triage.reconcile import _region, normalized_path

LEDGER_VERSION = "safety-evidence-ledger-v1"
# Decision of a location kept because the run is incomplete (no ranking on partial evidence).
PARTIAL_DECISION = "EV_KEPT_RUN_INCOMPLETE"
# Decision of a location kept because the comparison could not be made for it.
UNCOMPARED_DECISION = "EV_KEPT_NOT_COMPARED"

Finding = Mapping[str, Any]
SourceKey = tuple[str | None, int, int, int, int]

_REASON_FILTERED = (
    "Đã gạn khỏi danh sách rà chính: truy vấn có bằng chứng an toàn không còn báo luồng nào tới vị "
    "trí này, nên mọi luồng ({flows}) đều đã bị bác bỏ bằng barrier hay loại trừ sink đã chứng "
    "minh. Cảnh báo gốc được giữ để xem lại."
)
_REASON_KEPT = (
    "Truy vấn có bằng chứng an toàn vẫn báo {open} trên {flows} tới vị trí này: chưa chứng minh "
    "được an toàn, cần rà soát."
)
_REASON_PARTIAL = (
    "Lượt quét chạy dở nên bằng chứng an toàn chưa được đối chiếu; mục được giữ để rà soát."
)
_REASON_UNCOMPARED = (
    "Không đối chiếu được bằng chứng cho vị trí này (thiếu vùng mã hoặc nguồn của luồng, hay truy "
    "vấn bằng chứng báo một nguồn mà truy vấn gốc không báo); mục được giữ để rà soát."
)


def source_keys(finding: Finding) -> list[tuple[SourceKey, dict[str, Any]]] | None:
    """The sources of one result as (key, location); None when the result names none."""
    related = (finding.get("raw_result") or {}).get("relatedLocations")
    if not isinstance(related, list) or not related:
        return None
    found: dict[SourceKey, dict[str, Any]] = {}
    for item in related:
        physical = (item or {}).get("physicalLocation") or {}
        path = normalized_path((physical.get("artifactLocation") or {}).get("uri"))
        span = _region(physical.get("region"))
        if path is None or span is None:
            return None
        key = (path, span["startLine"], span["startColumn"], span["endLine"], span["endColumn"])
        found[key] = {"path": path, **span}
    return sorted(found.items())


def _flows_text(count: int) -> str:
    return f"{count} luồng"


def _ledger_for_location(
    unit: Mapping[str, Any],
    by_raw: Mapping[str, Finding],
    *,
    baseline_rule: str,
    evidence_rule: str,
    complete: bool,
) -> tuple[list[dict[str, Any]], str | None]:
    """One entry per baseline alert at the location, and the code that keeps it (None: filtered)."""
    findings = [by_raw[raw] for raw in unit["raw_finding_ids"] if raw in by_raw]
    baseline = [f for f in findings if f["rule_id"] == baseline_rule]
    evidence = [f for f in findings if f["rule_id"] == evidence_rule]
    evidence_sources: dict[SourceKey, list[str]] = {}
    evidence_named = True
    for finding in evidence:
        keys = source_keys(finding)
        if keys is None:
            evidence_named = False
            continue
        for key, _ in keys:
            evidence_sources.setdefault(key, []).append(finding["raw_id"])
    location_code: str | None = None
    if not complete:
        location_code = RUN_INCOMPLETE
    elif unit.get("mapping_status") != "mapped":
        location_code = EVIDENCE_QUERY_MISMATCH
    entries: list[dict[str, Any]] = []
    baseline_keys: set[SourceKey] = set()
    for finding in baseline:
        keys = source_keys(finding)
        flows: list[dict[str, Any]] = []
        if keys is not None:
            baseline_keys.update(key for key, _ in keys)
        if location_code is not None:
            status, code, by = REASON_NOT_CHECKED, location_code, None
            flows = [
                {
                    "source": source,
                    "status": REASON_NOT_CHECKED,
                    "refuted_by": None,
                    "kept_because": location_code,
                    "evidence_raw_ids": [],
                }
                for _, source in keys or []
            ]
        elif not evidence:
            # The evidence query reports nothing here: every flow to the location is removed.
            status, code, by = REASON_REFUTED, None, CODEQL_SAFETY_EVIDENCE
            flows = [
                {
                    "source": source,
                    "status": REASON_REFUTED,
                    "refuted_by": CODEQL_SAFETY_EVIDENCE,
                    "kept_because": None,
                    "evidence_raw_ids": [],
                }
                for _, source in keys or []
            ]
        elif keys is None or not evidence_named:
            # The location is still reported, but which flow cannot be told apart.
            status, code, by = REASON_OPEN, FLOW_STILL_REPORTED, None
        else:
            for key, source in keys:
                still = evidence_sources.get(key, [])
                flows.append(
                    {
                        "source": source,
                        "status": REASON_OPEN if still else REASON_REFUTED,
                        "refuted_by": None if still else CODEQL_SAFETY_EVIDENCE,
                        "kept_because": FLOW_STILL_REPORTED if still else None,
                        "evidence_raw_ids": sorted(still),
                    }
                )
            if all(flow["status"] == REASON_REFUTED for flow in flows):
                status, code, by = REASON_REFUTED, None, CODEQL_SAFETY_EVIDENCE
            else:
                status, code, by = REASON_OPEN, FLOW_STILL_REPORTED, None
        entries.append(
            {
                "raw_id": finding["raw_id"],
                "tool": finding["tool"],
                "rule_id": finding["rule_id"],
                "claim_family": "flow",
                "argument_role": None,
                "status": status,
                "refuted_by": by,
                "kept_because": code,
                "flows": flows,
                "evidence_raw_ids": sorted(f["raw_id"] for f in evidence),
            }
        )
    if location_code is not None:
        return entries, location_code
    # A source the evidence query reports but the baseline does not: the queries disagree here.
    if evidence and evidence_named and set(evidence_sources) - baseline_keys:
        for entry in entries:
            entry.update(
                status=REASON_NOT_CHECKED, refuted_by=None, kept_because=EVIDENCE_QUERY_MISMATCH
            )
        return entries, EVIDENCE_QUERY_MISMATCH
    if entries and all(entry["status"] == REASON_REFUTED for entry in entries):
        if evidence:
            # Every listed flow is gone, yet the location is still reported: keep it.
            for entry in entries:
                entry.update(
                    status=REASON_NOT_CHECKED, refuted_by=None, kept_because=EVIDENCE_QUERY_MISMATCH
                )
            return entries, EVIDENCE_QUERY_MISMATCH
        return entries, None
    codes = [entry["kept_because"] for entry in entries if entry["kept_because"]]
    return entries, codes[0] if codes else NO_EVIDENCE


def apply_ledger(
    units: Sequence[Mapping[str, Any]],
    assessments: Sequence[Mapping[str, Any]],
    findings: Sequence[Finding],
    *,
    baseline_rule: str,
    evidence_rule: str,
    complete: bool,
) -> list[dict[str, Any]]:
    """The assessments of `assess_with_evidence` with a ledger, kept where it cannot compare."""
    by_raw = {finding["raw_id"]: finding for finding in findings}
    by_unit = {unit["unit_id"]: unit for unit in units}
    result = []
    for assessment in assessments:
        unit = by_unit[assessment["unit_id"]]
        entries, kept = _ledger_for_location(
            unit,
            by_raw,
            baseline_rule=baseline_rule,
            evidence_rule=evidence_rule,
            complete=complete,
        )
        flows = sum(max(1, len(entry["flows"])) for entry in entries)
        open_flows = sum(
            1 for entry in entries for flow in entry["flows"] if flow["status"] == REASON_OPEN
        ) or sum(1 for entry in entries if entry["status"] == REASON_OPEN)
        old = dict(assessment["adjudication"])
        if kept is None:
            filtered = True
            reason = _REASON_FILTERED.format(flows=_flows_text(flows))
            priority, decision = "P4", assessment["decision_id"]
        elif kept == RUN_INCOMPLETE:
            filtered = False
            reason = _REASON_PARTIAL
            priority, decision = "U", PARTIAL_DECISION
        elif kept == EVIDENCE_QUERY_MISMATCH:
            filtered = False
            reason = _REASON_UNCOMPARED
            priority, decision = "P1", UNCOMPARED_DECISION
        else:
            filtered = False
            reason = _REASON_KEPT.format(open=_flows_text(open_flows), flows=_flows_text(flows))
            priority, decision = "P1", assessment["decision_id"]
        adjudication = {
            "version": LEDGER_VERSION,
            "status": "filtered" if filtered else "kept",
            "rule": CODEQL_SAFETY_EVIDENCE if filtered else None,
            "rules": [CODEQL_SAFETY_EVIDENCE] if filtered else [],
            "kept_because": [] if filtered else [kept],
            "reason": reason,
            "evidence": old.get("evidence", []) if filtered else [],
            "reasons": entries,
        }
        candidate = {**assessment["candidate"], "priority": priority}
        result.append(
            {
                **assessment,
                "priority": priority,
                "decision_id": decision,
                "reason": reason,
                "candidate": candidate,
                "disposition": FILTERED if filtered else REVIEW,
                "adjudication": adjudication,
            }
        )
    return result
