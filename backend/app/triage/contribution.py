"""The per-unit contribution record of a cell run, and the merge-off view.

contribution-record-v0.1 (artifacts/post-h7-improvement/INTEGRATION/OUTPUT-SCHEMA.md). For one
unit it states which component found it (tool, rule set, level), what was merged into it, which
rule filtered or moved it and with which evidence state, the typed assumptions, the threat-model
mode applied and the reasons of its rank. It holds no label and no confirmed-site flag: an
evaluator joins labels on `location` or `merged_unit_id`.

The five kinds of contribution stay apart in `effects`: filtered with evidence, merged, moved to
the reference list, out of review scope; review volume is what remains (`final`). Two more kinds
mark what the cell layer did to a rule decision: kept by the safety policy, kept by a switch.

Alerts of several tools on the same syntactic pattern are one piece of evidence; each distinct
data-flow rule that is not audit-oriented is a piece of its own (`independent_evidence`).

Pure, stdlib only.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, TypedDict

SCHEMA: Final = "contribution-record-v0.3"

FILTERED_WITH_EVIDENCE: Final = "filtered_with_evidence"
MERGED: Final = "merged"
MOVED_TO_REFERENCE: Final = "moved_to_reference"
OUT_OF_SCOPE: Final = "out_of_scope"
KEPT_BY_POLICY: Final = "kept_by_policy"
KEPT_BY_SWITCH: Final = "kept_by_switch"
EFFECT_KINDS: Final = (
    FILTERED_WITH_EVIDENCE,
    MERGED,
    MOVED_TO_REFERENCE,
    OUT_OF_SCOPE,
    KEPT_BY_POLICY,
    KEPT_BY_SWITCH,
)


class Location(TypedDict):
    path: str | None
    start_line: int | None
    end_line: int | None
    basis: str


class FoundBy(TypedDict):
    raw_id: str
    tool: str
    rule_id: str | None
    source_id: str | None
    rule_set: str | None
    level: str | None
    claim_family: str | None
    audit_oriented: bool | None


class Effect(TypedDict):
    kind: str
    component: str
    mechanism: str


class ContributionRecord(TypedDict):
    schema: str
    unit_id: str
    merged_unit_id: str
    snapshot_sha256: str | None
    cell_id: str
    cell_sha256: str
    arm: str
    family: str
    language: str
    location: Location
    found_by: list[FoundBy]
    merge: dict[str, Any]
    adjudication: dict[str, Any]
    evidence: dict[str, Any]
    threat_model: dict[str, Any]
    scope: dict[str, Any]
    list: dict[str, Any]
    effects: list[Effect]
    final: dict[str, Any]


@dataclass(frozen=True, slots=True)
class CellFacts:
    """What the record needs to know about the cell that produced the unit."""

    cell_id: str
    cell_sha256: str
    family: str
    language: str
    list_policy: str
    threat_mode: str
    safety_policy: str | None
    review_scope: str | None
    merge: bool
    derivation: str | None
    # (tool, reported rule ID) -> {"id", "rule_set", "level"} of the declared detection source.
    source_of: Callable[[str, str], Mapping[str, Any] | None]
    # The arm the cell declares (A1, A2, A3).
    arm: str = ""


def location_of(unit: Mapping[str, Any]) -> Location:
    for basis in ("sink_span", "reported_region"):
        span = unit.get(basis)
        if isinstance(span, Mapping) and isinstance(span.get("startLine"), int):
            end = span.get("endLine")
            return {
                "path": unit.get("path"),
                "start_line": span["startLine"],
                "end_line": end if isinstance(end, int) else span["startLine"],
                "basis": basis,
            }
    return {"path": unit.get("path"), "start_line": None, "end_line": None, "basis": "none"}


def independent_evidence(claims: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Pieces of evidence behind a unit: one for any pattern claims, one per ORIGIN of a
    non-audit flow rule (`rule_origin` when the claim declares one, else the canonical rule
    ID: a rule and its port in another tool are one piece)."""
    flows = sorted(
        {
            str(claim.get("rule_origin") or claim.get("canonical_rule_id") or claim.get("rule_id"))
            for claim in claims
            if claim.get("claim_family") == "flow" and claim.get("audit_oriented") is False
        }
    )
    pattern = int(
        any(
            claim.get("claim_family") != "flow" or claim.get("audit_oriented") is not False
            for claim in claims
        )
    )
    return {"pattern": pattern, "flow_rules": flows, "pieces": pattern + len(flows)}


def split_unit_id(unit_id: str, raw_id: str) -> str:
    """The ID of the one-alert unit made from `raw_id` of merged unit `unit_id`."""
    return hashlib.sha256(f"{unit_id}:{raw_id}".encode()).hexdigest()


def split_alerts(
    units: Sequence[Mapping[str, Any]], assessments: Sequence[Mapping[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The merge-off view: one unit per alert, each inheriting its merged unit's assessment.

    Nothing is adjudicated again. Every split unit and assessment carries `merged_unit_id`, so
    labels keyed on the merged unit, or on its place, still join. It shows what the merge step
    does to the number of items a reader meets, and nothing else.
    """
    by_unit = {assessment["unit_id"]: assessment for assessment in assessments}
    split_units: list[dict[str, Any]] = []
    split_assessments: list[dict[str, Any]] = []
    for unit in units:
        assessment = by_unit[unit["unit_id"]]
        claims = [c for c in assessment.get("finding_evidence") or [] if isinstance(c, Mapping)]
        mappings = [m for m in unit.get("mappings") or [] if isinstance(m, Mapping)]
        for raw_id in unit["raw_finding_ids"]:
            identifier = split_unit_id(str(unit["unit_id"]), str(raw_id))
            mapping = [m for m in mappings if m.get("raw_id") == raw_id]
            tools = [str(m["tool"]) for m in mapping if m.get("tool")] or list(
                unit.get("tools") or []
            )
            split_units.append(
                {
                    **unit,
                    "unit_id": identifier,
                    "merged_unit_id": unit["unit_id"],
                    "raw_finding_ids": [raw_id],
                    "tools": tools,
                    "mappings": mapping,
                }
            )
            split_assessments.append(
                {
                    **assessment,
                    "unit_id": identifier,
                    "merged_unit_id": unit["unit_id"],
                    "tools": tools,
                    "finding_evidence": [c for c in claims if c.get("raw_id") == raw_id],
                }
            )
    return split_units, split_assessments


def _found_by(
    unit: Mapping[str, Any],
    assessment: Mapping[str, Any],
    findings: Mapping[str, Mapping[str, Any]],
    cell: CellFacts,
) -> list[FoundBy]:
    claims = {
        claim.get("raw_id"): claim
        for claim in assessment.get("finding_evidence") or []
        if isinstance(claim, Mapping)
    }
    found: list[FoundBy] = []
    for raw_id in unit.get("raw_finding_ids") or []:
        finding = findings.get(raw_id) or {}
        claim = claims.get(raw_id) or {}
        tool = str(finding.get("tool") or claim.get("tool") or str(raw_id).split(":", 1)[0])
        reported = str(finding.get("rule_id") or claim.get("rule_id") or "")
        source = cell.source_of(tool, reported) or {}
        found.append(
            {
                "raw_id": str(raw_id),
                "tool": tool,
                "rule_id": claim.get("canonical_rule_id") or reported or None,
                "source_id": source.get("id"),
                "rule_set": source.get("rule_set"),
                "level": source.get("level"),
                "claim_family": claim.get("claim_family"),
                "audit_oriented": claim.get("audit_oriented"),
            }
        )
    return found


def contribution_record(
    unit: Mapping[str, Any],
    assessment: Mapping[str, Any],
    findings: Mapping[str, Mapping[str, Any]],
    cell: CellFacts,
) -> ContributionRecord:
    """The record of one unit of a cell run (module docstring)."""
    adjudication = assessment.get("adjudication") or {}
    policy = assessment.get("cell_policy") or {}
    switch = assessment.get("cell_switch") or {}
    listing = assessment.get("review_list") or {}
    claims = [c for c in assessment.get("finding_evidence") or [] if isinstance(c, Mapping)]
    disposition = str(assessment.get("disposition", "review"))
    rules = [str(rule) for rule in adjudication.get("rules") or []]
    rule_filtered = adjudication.get("status") == "filtered"
    alerts = len(unit.get("raw_finding_ids") or [])
    candidate = assessment.get("candidate") or {}
    final_list = listing.get("list") if disposition == "review" else None
    effects: list[Effect] = []
    if disposition == "filtered":
        effects += [
            {"kind": FILTERED_WITH_EVIDENCE, "component": rule, "mechanism": "none"}
            for rule in rules or ["unknown"]
        ]
    if cell.merge and alerts > 1:
        effects.append(
            {
                "kind": MERGED,
                "component": str(assessment.get("reconciler_version") or "merge"),
                "mechanism": "none",
            }
        )
    if final_list == "reference":
        effects.append(
            {
                "kind": MOVED_TO_REFERENCE,
                "component": str(listing.get("version")),
                "mechanism": "none",
            }
        )
    if disposition == "out_of_scope":
        effects.append(
            {"kind": OUT_OF_SCOPE, "component": str(cell.review_scope), "mechanism": "none"}
        )
    if policy.get("decision") == "kept" and policy.get("rule_decision") == "filter":
        effects.append(
            {
                "kind": KEPT_BY_POLICY,
                "component": str(policy.get("version")),
                "mechanism": "post-step",
            }
        )
    if switch:
        effects.append(
            {
                "kind": KEPT_BY_SWITCH,
                "component": ",".join(str(rule) for rule in switch.get("rules") or []),
                "mechanism": str(switch.get("mechanism")),
            }
        )
    if not policy:
        state = "not_derived" if cell.safety_policy is None else "not_applicable"
    elif policy.get("rule_decision") != "filter":
        state = "not_applicable"
    else:
        state = str(policy.get("evidence_state") or "not_enough_evidence")
    return {
        "schema": SCHEMA,
        "unit_id": str(unit["unit_id"]),
        "merged_unit_id": str(unit.get("merged_unit_id") or unit["unit_id"]),
        "snapshot_sha256": unit.get("snapshot_sha256"),
        "cell_id": cell.cell_id,
        "cell_sha256": cell.cell_sha256,
        "arm": cell.arm,
        "family": cell.family,
        "language": cell.language,
        "location": location_of(unit),
        "found_by": _found_by(unit, assessment, findings, cell),
        "merge": {
            "applied": cell.merge,
            "alerts": alerts,
            "tools": sorted({str(tool) for tool in unit.get("tools") or []}),
            "methods": sorted(
                {
                    str(mapping.get("mapping_method"))
                    for mapping in unit.get("mappings") or []
                    if isinstance(mapping, Mapping) and mapping.get("mapping_method")
                }
            ),
            "candidate_key": candidate.get("key"),
            "candidate_units": len(candidate.get("unit_ids") or []) or None,
            "independent_evidence": independent_evidence(claims),
        },
        "adjudication": {
            "rule_decision": "filter" if rule_filtered else "keep",
            "rules": rules,
            "reasons": [
                {
                    "raw_id": reason.get("raw_id"),
                    "status": reason.get("status"),
                    "refuted_by": reason.get("refuted_by"),
                }
                for reason in adjudication.get("reasons") or []
                if isinstance(reason, Mapping)
            ],
            "kept_because": list(adjudication.get("kept_because") or []),
            "version": adjudication.get("version"),
        },
        "evidence": {
            # `state` is what the evidence provider derived; `policy_state` is the state the
            # policy's decision rests on (a fail-closed code makes it not_enough_evidence).
            "state": state,
            "policy_state": policy.get("state") if policy else None,
            "analysis_assumptions": policy.get("analysis_assumptions") if policy else None,
            "proofs": list(policy.get("proofs") or []),
            "file_coverage": dict(policy.get("file_coverage") or {}),
            "assumptions": list(policy.get("assumptions") or []),
            "gaps": [{"id": gap} for gap in policy.get("gaps") or []],
            "steps": dict(policy.get("steps") or {}),
            "derivation": policy.get("derivation") if policy else None,
        },
        "threat_model": {
            "mode": cell.threat_mode,
            "policy": cell.safety_policy,
            "decision": policy.get("decision"),
            "code": policy.get("code"),
        },
        "scope": {"scope": cell.review_scope, "out_of_scope": disposition == "out_of_scope"},
        "list": {
            "policy": cell.list_policy,
            "version": listing.get("version"),
            "list": final_list,
            "rank": listing.get("rank"),
            "rank_reasons": list(listing.get("rank_reasons") or []),
        },
        "effects": effects,
        "final": {"disposition": disposition, "list": final_list},
    }
