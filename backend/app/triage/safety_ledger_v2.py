"""Reason ledger v2 for CWE-22 safety evidence (path-traversal-v0.5): keep what cannot be compared.

Ledger v1 (`safety_ledger.py`, path-traversal-v0.4, kept byte for byte) filters a location when the
evidence query reports nothing there, even when the baseline alert names no source: the silence is
read as the refutation of every flow, named or not. v2 does not take that step. A flow is refuted
only when it can be named and the evidence query no longer reports it, so:

- a baseline alert that names no source (no usable `relatedLocations`) keeps its location, whether
  the evidence query reports something there or not (`baseline_alert_names_no_source`);
- an evidence result at the location that names no source keeps it too, since which flows it still
  reports cannot be told (`evidence_result_names_no_source`);
- everything else is v1's decision: partial runs, locations without a region, a source the evidence
  query names but the baseline does not, and the per-flow comparison.

Every entry keeps the alert's `raw_id`, which names the result in the SARIF the tool wrote; the unit
read gives each raw alert its place in `/report.sarif`. Pure: no I/O.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from app.triage.adjudicate import (
    NO_EVIDENCE,
    REASON_NOT_CHECKED,
    REVIEW,
    RUN_INCOMPLETE,
)
from app.triage.safety_ledger import apply_ledger, source_keys

LEDGER_VERSION = "safety-evidence-ledger-v2"
# Decision of a location kept because some flow there cannot be named.
SOURCES_UNKNOWN_DECISION = "EV_KEPT_SOURCES_UNKNOWN"
BASELINE_SOURCES_MISSING = "baseline_alert_names_no_source"
EVIDENCE_SOURCES_MISSING = "evidence_result_names_no_source"

Finding = Mapping[str, Any]

_REASON_SOURCES = (
    "Không đối chiếu được từng luồng tại vị trí này: {what}. Không luồng nào được coi là đã bị "
    "bác bỏ khi chưa gọi tên được nó, nên mục được giữ để rà soát; cảnh báo gốc ({raw_ids}) "
    "nằm trong SARIF của lượt quét."
)
_WHAT = {
    BASELINE_SOURCES_MISSING: "cảnh báo của truy vấn gốc không nêu nguồn",
    EVIDENCE_SOURCES_MISSING: "kết quả của truy vấn bằng chứng không nêu nguồn",
}


def _missing_sources(
    unit: Mapping[str, Any], by_raw: Mapping[str, Finding], baseline_rule: str, evidence_rule: str
) -> str | None:
    """Which side of the comparison names no source at this location, if any."""
    findings = [by_raw[raw] for raw in unit["raw_finding_ids"] if raw in by_raw]
    if any(f["rule_id"] == baseline_rule and source_keys(f) is None for f in findings):
        return BASELINE_SOURCES_MISSING
    if any(f["rule_id"] == evidence_rule and source_keys(f) is None for f in findings):
        return EVIDENCE_SOURCES_MISSING
    return None


def apply_ledger_v2(
    units: Sequence[Mapping[str, Any]],
    assessments: Sequence[Mapping[str, Any]],
    findings: Sequence[Finding],
    *,
    baseline_rule: str,
    evidence_rule: str,
    complete: bool,
) -> list[dict[str, Any]]:
    """Ledger v1, then every location with a flow that cannot be named is kept with the reason."""
    v1 = apply_ledger(
        units,
        assessments,
        findings,
        baseline_rule=baseline_rule,
        evidence_rule=evidence_rule,
        complete=complete,
    )
    by_raw = {finding["raw_id"]: finding for finding in findings}
    by_unit = {unit["unit_id"]: unit for unit in units}
    result = []
    for assessment in v1:
        record = dict(assessment["adjudication"])
        record["version"] = LEDGER_VERSION
        missing = _missing_sources(
            by_unit[assessment["unit_id"]], by_raw, baseline_rule, evidence_rule
        )
        # A partial run already keeps every location unchecked; its reason stays the first one.
        if missing is None or record["kept_because"] == [RUN_INCOMPLETE]:
            result.append({**assessment, "adjudication": record})
            continue
        entries = []
        for entry in record["reasons"]:
            # v1 lists no flow when it could not compare them; name the alert's own sources here.
            named = source_keys(by_raw[entry["raw_id"]]) or []
            sources = [flow["source"] for flow in entry["flows"]] or [src for _, src in named]
            flows = [
                {
                    "source": source,
                    "status": REASON_NOT_CHECKED,
                    "refuted_by": None,
                    "kept_because": missing,
                    "evidence_raw_ids": [],
                }
                for source in sources
            ]
            entries.append(
                {
                    **entry,
                    "status": REASON_NOT_CHECKED,
                    "refuted_by": None,
                    "kept_because": missing,
                    "flows": flows,
                }
            )
        raw_ids = ", ".join(entry["raw_id"] for entry in entries)
        reason = _REASON_SOURCES.format(what=_WHAT[missing], raw_ids=raw_ids)
        result.append(
            {
                **assessment,
                "priority": "P1",
                "decision_id": SOURCES_UNKNOWN_DECISION,
                "reason": reason,
                "candidate": {**assessment["candidate"], "priority": "P1"},
                "disposition": REVIEW,
                "adjudication": {
                    "version": LEDGER_VERSION,
                    "status": "kept",
                    "rule": None,
                    "rules": [],
                    # The location-level code is one `service.evidence_state` reads as "not enough
                    # evidence"; the entries say which side named no source.
                    "kept_because": [NO_EVIDENCE],
                    "reason": reason,
                    "evidence": [],
                    "reasons": entries,
                },
            }
        )
    return result
