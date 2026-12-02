"""One alert list as a list policy, beside the review/reference split.

A cell that names one of these policies gets ONE list: every unit still under review after
adjudication, the safety policy and the review scope is on it (`list: "review"`), none is moved
to a reference list, and each carries its place and the reasons for it. A filtered or
out-of-scope unit gets no entry, as under the split (`app.triage.evidence_list`), which stays
available and unchanged. Three versions, selectable per cell:

`unified-list-v0` (list variant L0). No ranking: the units in the order of their place (path,
first line, unit ID). The number of tools that report a unit is not used at all.

`unified-rank-v1`. A unit is read before another when, in this order:

1. it has a data-flow claim of a rule that is not audit-oriented (`non_audit_flow_claim`
   raises it), and the other has none;
2. its tier in the member's own policy is higher (P1, P2, U, P3, P4: `member_tier`);
3. it was not kept by the safety policy as conditionally safe, and the other was
   (`conditionally_safe_under_assumptions` lowers a unit, naming the assumptions);
4. its path, its first line and its unit ID come first (a stable tie-break, no meaning).

`unified-rank-v2` (list variant L1). Ranked by the quality and the mechanism of the evidence
only. Evidence is told apart by ANALYSIS MECHANISM (a data-flow claim of a rule that is not
audit-oriented, against a syntactic pattern or an audit-oriented rule) and by RULE ORIGIN (a
rule and its port or copy in another tool are one rule: every pattern or audit-oriented claim
at one call is ONE piece, each distinct non-audit data-flow rule is a piece). The member's tier
is recorded and NOT used, because a tier may count tools. A unit is read before another when:

1. it has a non-audit data-flow claim and the other has none (`non_audit_flow_claim`);
2. it has more independent pieces of evidence (`independent_pieces`);
3. it carries no optional rank reason that lowers it and the other does: a reason recorded by
   an evidence step in `adjudication.rank_reasons` (today `sql_text_not_executed`: the SQL
   text is raised, logged, compared or printed, not executed; a unit conditionally so comes
   before a unit so on evidence);
4. it was not kept by the safety policy as conditionally safe, and the other was;
5. its path, its first line and its unit ID come first.

What does NOT move a unit, and is recorded so that a reader sees it was considered:

- several tools reporting the same syntactic pattern at one call are one piece of evidence
  (`same_pattern_counts_once`);
- an incomplete run lowers nothing (`run_incomplete_no_lowering`): a missing confirmation on a
  run that did not finish says nothing;
- a unit kept because its evidence is not enough keeps its place
  (`not_enough_evidence_no_lowering`).

A list is a reading order, not evidence that an alert is false: it changes neither the
disposition nor the tier, the alerts or the adjudication record, and it is never counted as a
reduction of false alerts. Pure, stdlib only.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Final

VERSION: Final = "unified-rank-v1"
PLAIN_VERSION: Final = "unified-list-v0"
MECHANISM_VERSION: Final = "unified-rank-v2"
VERSIONS: Final = (PLAIN_VERSION, VERSION, MECHANISM_VERSION)
REVIEW_LIST: Final = "review"
_TIER_ORDER: Final = {"P1": 0, "P2": 1, "U": 2, "P3": 3, "P4": 4}
_CONDITIONAL_KEPT: Final = "conditionally_safe_kept_in_cautious_mode"
_KEPT: Final = "kept"
# Optional rank reasons an evidence step may record, and how far each lowers a unit (by state).
_LOWERING_REASONS: Final[Mapping[str, Mapping[str, int]]] = {
    "sql_text_not_executed": {"conditionally_safe": 1, "safe_on_evidence": 2},
}

RAISE: Final = "raise"
LOWER: Final = "lower"
NO_EFFECT: Final = "none"


def _reason(effect: str, code: str, evidence: Sequence[str]) -> dict[str, Any]:
    return {"effect": effect, "code": code, "evidence": list(evidence)}


def _line(unit: Mapping[str, Any]) -> int:
    span = unit.get("sink_span") or unit.get("reported_region") or {}
    line = span.get("startLine")
    return line if isinstance(line, int) else 0


def _claims(assessment: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [c for c in assessment.get("finding_evidence") or [] if isinstance(c, Mapping)]


def _flows(claims: Sequence[Mapping[str, Any]]) -> list[str]:
    """The distinct ORIGINS of the data-flow rules that are not audit-oriented.

    A rule's origin is the `rule_origin` its claim declares (a port or copy of a rule in
    another tool names the rule it was made from), else its canonical rule ID. Two rules of
    one origin are one piece of evidence, whichever tools they belong to.
    """
    return sorted(
        {
            str(claim.get("rule_origin") or claim.get("canonical_rule_id") or claim.get("rule_id"))
            for claim in claims
            if claim.get("claim_family") == "flow" and claim.get("audit_oriented") is False
        }
    )


def _pattern_tools(claims: Sequence[Mapping[str, Any]]) -> list[str]:
    """Tools whose claim here is a syntactic pattern or an audit-oriented rule: one piece."""
    return sorted(
        {
            str(claim.get("tool"))
            for claim in claims
            if claim.get("claim_family") != "flow" or claim.get("audit_oriented") is not False
        }
    )


def _policy_reasons(assessment: Mapping[str, Any], complete: bool) -> tuple[bool, list[Any]]:
    reasons: list[dict[str, Any]] = []
    policy = assessment.get("cell_policy") or {}
    conditional = policy.get("decision") == _KEPT and policy.get("code") == _CONDITIONAL_KEPT
    if conditional:
        reasons.append(
            _reason(
                LOWER,
                "conditionally_safe_under_assumptions",
                sorted(str(item.get("id")) for item in policy.get("assumptions") or []),
            )
        )
    elif policy.get("decision") == _KEPT and policy.get("rule_decision") == "filter":
        reasons.append(_reason(NO_EFFECT, "not_enough_evidence_no_lowering", [str(policy["code"])]))
    if not complete:
        reasons.append(_reason(NO_EFFECT, "run_incomplete_no_lowering", []))
    return conditional, reasons


def _signals(
    assessment: Mapping[str, Any], *, complete: bool
) -> tuple[tuple[int, ...], list[dict[str, Any]]]:
    claims = _claims(assessment)
    flows = _flows(claims)
    reasons: list[dict[str, Any]] = []
    if flows:
        reasons.append(_reason(RAISE, "non_audit_flow_claim", flows))
    tier = str(assessment.get("priority"))
    reasons.append(_reason(NO_EFFECT, "member_tier", [tier]))
    pattern_tools = sorted(
        {str(claim.get("tool")) for claim in claims if claim.get("claim_family") != "flow"}
    )
    if len(pattern_tools) > 1:
        reasons.append(_reason(NO_EFFECT, "same_pattern_counts_once", pattern_tools))
    conditional, more = _policy_reasons(assessment, complete)
    key = (0 if flows else 1, _TIER_ORDER.get(tier, len(_TIER_ORDER)), 1 if conditional else 0)
    return key, [*reasons, *more]


def _mechanism_signals(
    assessment: Mapping[str, Any], *, complete: bool
) -> tuple[tuple[int, ...], list[dict[str, Any]]]:
    """unified-rank-v2: the mechanism and the independent pieces of the evidence, no tier."""
    claims = _claims(assessment)
    flows = _flows(claims)
    pattern_tools = _pattern_tools(claims)
    pieces = len(flows) + (1 if pattern_tools else 0)
    reasons: list[dict[str, Any]] = []
    if flows:
        reasons.append(_reason(RAISE, "non_audit_flow_claim", flows))
    reasons.append(
        _reason(
            RAISE if pieces > 1 else NO_EFFECT,
            "independent_pieces",
            [*(f"flow:{rule}" for rule in flows), *(["pattern"] if pattern_tools else [])],
        )
    )
    if len(pattern_tools) > 1:
        reasons.append(_reason(NO_EFFECT, "same_pattern_counts_once", pattern_tools))
    reasons.append(_reason(NO_EFFECT, "member_tier_not_used", [str(assessment.get("priority"))]))
    lowered = 0
    recorded = (assessment.get("adjudication") or {}).get("rank_reasons") or []
    for item in recorded:
        if not isinstance(item, Mapping) or item.get("reason") not in _LOWERING_REASONS:
            continue
        code, state = str(item["reason"]), str(item.get("state"))
        step = _LOWERING_REASONS[code].get(state, 0)
        if step:
            lowered = max(lowered, step)
            reasons.append(_reason(LOWER, code, [state, *(str(u) for u in item.get("uses") or [])]))
    conditional, more = _policy_reasons(assessment, complete)
    key = (0 if flows else 1, -pieces, lowered, 1 if conditional else 0)
    return key, [*reasons, *more]


def _plain_signals(
    assessment: Mapping[str, Any], *, complete: bool
) -> tuple[tuple[int, ...], list[dict[str, Any]]]:
    """unified-list-v0: no ranking at all."""
    return (), [_reason(NO_EFFECT, "no_ranking", ["path", "first line", "unit ID"])]


_SIGNALS: Final = {
    VERSION: _signals,
    MECHANISM_VERSION: _mechanism_signals,
    PLAIN_VERSION: _plain_signals,
}


def _sentence(rank: int, total: int, reasons: Sequence[Mapping[str, Any]], version: str) -> str:
    codes = {str(reason["code"]) for reason in reasons if reason["effect"] != NO_EFFECT}
    parts = [f"Vị trí {rank}/{total} trên danh sách thống nhất"]
    if version == PLAIN_VERSION:
        parts.append("xếp theo vị trí trong mã, không xếp hạng")
    if "non_audit_flow_claim" in codes:
        parts.append(
            "được đưa lên vì có lời khẳng định luồng dữ liệu của một luật không phải audit"
        )
    if "independent_pieces" in codes:
        parts.append("có hơn một bằng chứng độc lập theo cơ chế phân tích và nguồn gốc luật")
    if "sql_text_not_executed" in codes:
        parts.append("được xếp sau vì văn bản SQL ở đây không được thực thi")
    if "conditionally_safe_under_assumptions" in codes:
        parts.append(
            "được xếp sau các mục cùng bậc vì chỉ an toàn khi các giả định nêu kèm được chấp nhận"
        )
    return "; ".join(parts) + ". Mọi mục đang rà đều nằm trên danh sách này; không mục nào bị gạn."


def rank_units(
    units: Sequence[Mapping[str, Any]],
    assessments: Sequence[Mapping[str, Any]],
    *,
    complete: bool,
    version: str = VERSION,
) -> list[dict[str, Any]]:
    """The assessments with a `review_list` entry of `version` on every unit under review.

    `units` and `assessments` are parallel. Any list entry a unit already had is replaced;
    a unit that is filtered or out of scope loses its entry. Nothing else changes.
    """
    if version not in _SIGNALS:
        raise ValueError(f"Unknown unified list: {version!r}")
    signals = _SIGNALS[version]
    by_unit = {unit["unit_id"]: unit for unit in units}
    keyed: list[tuple[tuple[Any, ...], str, tuple[int, ...], list[dict[str, Any]]]] = []
    for assessment in assessments:
        if assessment.get("disposition", REVIEW_LIST) != REVIEW_LIST:
            continue
        key, reasons = signals(assessment, complete=complete)
        unit = by_unit.get(assessment["unit_id"], {})
        order = (*key, str(unit.get("path") or ""), _line(unit), str(assessment["unit_id"]))
        keyed.append((order, str(assessment["unit_id"]), key, reasons))
    keyed.sort(key=lambda item: item[0])
    entries: dict[str, dict[str, Any]] = {}
    for rank, (_, unit_id, key, reasons) in enumerate(keyed, start=1):
        entries[unit_id] = {
            "version": version,
            "list": REVIEW_LIST,
            "rank": rank,
            "rank_key": list(key),
            "rank_reasons": reasons,
            "reason": _sentence(rank, len(keyed), reasons, version),
        }
    ranked: list[dict[str, Any]] = []
    for assessment in assessments:
        item = {key: value for key, value in assessment.items() if key != "review_list"}
        entry = entries.get(str(assessment["unit_id"]))
        if entry is not None:
            item["review_list"] = {**entry, "priority": assessment.get("priority")}
        ranked.append(item)
    return ranked
