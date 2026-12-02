"""The evidence dossier of one alert unit: `evidence-dossier-v1`.

Every unit a scan with a safety policy stores carries one, whatever was decided about it. It has
eight parts, each a key of the record:

1. `sources`        who reported the unit: tool, rule or query, and the origin class of the rule;
2. `location`       file, lines, and the call or sink;
3. `code_evidence`  the source locations each claim rests on, every one with file and line;
4. `conditions`     the conditions under which the decision holds;
5. `assumptions`    the named assumptions of the decision;
6. `coverage`       the state of the analysis behind the unit: every step with its status and,
                    for a partial step, whether the unit's file was analysed;
7. `priority`       which list the unit is on, by which rule of its weakness group, and why;
8. `decision`       the final decision, the policy's decision and the rule's proposal.

A state of evidence is not a verdict on the code. Paths are relative to the snapshot. The record
holds no label. Pure, standard library only.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any, Final

SCHEMA: Final = "evidence-dossier-v1"
PARTS: Final = (
    "sources",
    "location",
    "code_evidence",
    "conditions",
    "assumptions",
    "coverage",
    "priority",
    "decision",
)
# Coverage of the analysis behind a unit.
COMPLETE: Final = "complete"
PARTIAL: Final = "partial"
FAILED: Final = "failed"
UNKNOWN: Final = "unknown"
SINGLE_LIST: Final = "single-list"
# Kinds of code evidence that come from a proof (a rule's evidence or a fact the policy read),
# as opposed to the place a tool reported.
PROOF_KINDS: Final = frozenset(
    {"constant", "channel_value", "normalisation", "root_binding", "destination", "value_origin"}
)
_WORK_PREFIX: Final = re.compile(r"^(?:tmp\.)?scan-[0-9a-f-]{36}-[A-Za-z0-9_]+\.")
_FLOW_TOOLS: Final = frozenset({"codeql"})


def rule_name(rule_id: object) -> str | None:
    """A reported rule ID without the scan's work folder Semgrep puts in front of it."""
    if not isinstance(rule_id, str) or not rule_id:
        return None
    return _WORK_PREFIX.sub("", rule_id)


def origin_of(rule_id: str | None) -> str:
    """`project` for a rule or query written in this project (`st-…`, `st/…`), else `upstream`."""
    last = (rule_id or "").replace("/", ".").split(".")[-1]
    return "project" if (rule_id or "").startswith("st/") or last.startswith("st-") else "upstream"


def _line(span: object) -> int | None:
    if isinstance(span, Mapping):
        line = span.get("startLine", span.get("line"))
        return line if isinstance(line, int) else None
    return None


def _sources(
    unit: Mapping[str, Any],
    assessment: Mapping[str, Any],
    findings: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    claims = {
        claim.get("raw_id"): claim
        for claim in assessment.get("finding_evidence") or []
        if isinstance(claim, Mapping)
    }
    sources: list[dict[str, Any]] = []
    for raw_id in unit.get("raw_finding_ids") or []:
        finding = findings.get(raw_id) or {}
        claim = claims.get(raw_id) or {}
        tool = str(finding.get("tool") or claim.get("tool") or str(raw_id).split(":", 1)[0])
        rule = rule_name(claim.get("canonical_rule_id")) or rule_name(
            finding.get("rule_id") or claim.get("rule_id")
        )
        family = claim.get("claim_family")
        sources.append(
            {
                "raw_id": str(raw_id),
                "tool": tool,
                "rule_id": rule,
                "origin": origin_of(rule),
                # What kind of claim the rule makes: the member's own class when it has one,
                # else by tool (a data-flow query, or a pattern rule).
                "kind": str(family or ("flow" if tool in _FLOW_TOOLS else "pattern")),
                "audit_oriented": claim.get("audit_oriented"),
                "query": claim.get("query"),
            }
        )
    return sources


def _location(unit: Mapping[str, Any]) -> dict[str, Any]:
    for basis in ("sink_span", "reported_region"):
        span = unit.get(basis)
        if isinstance(span, Mapping) and isinstance(span.get("startLine"), int):
            end = span.get("endLine")
            return {
                "path": unit.get("path"),
                "start_line": span["startLine"],
                "end_line": end if isinstance(end, int) else span["startLine"],
                "basis": basis,
                "sink_kind": unit.get("sink_kind"),
                "callee": unit.get("callee"),
            }
    return {
        "path": unit.get("path"),
        "start_line": None,
        "end_line": None,
        "basis": "none",
        "sink_kind": unit.get("sink_kind"),
        "callee": unit.get("callee"),
    }


def _item(
    kind: str, path: object, line: object, origin: str, /, **more: Any
) -> dict[str, Any] | None:
    if not isinstance(path, str) or not path or not isinstance(line, int):
        return None
    return {"kind": kind, "path": path, "line": line, "from": origin, **more}


def _proof_items(path: object, proof: Mapping[str, Any]) -> list[dict[str, Any] | None]:
    """The places a proof names, each with the file and the line it was read at."""
    name = str(proof.get("id") or proof.get("kind") or proof.get("rule") or "proof")
    where = proof.get("path") or path
    items: list[dict[str, Any] | None] = []
    for element in proof.get("elements") or []:
        if isinstance(element, Mapping):
            span = element.get("span") or element
            items.append(_item("constant", where, _line(span), name, text=element.get("text")))
    for channel, found in (proof.get("channels") or {}).items():
        if not isinstance(found, Mapping) or found.get("state") not in ("proven", "unknown"):
            continue
        # A channel that is passed but not determined is cited too (where it is passed); it is
        # not a proof kind, so it never makes a removal traceable.
        items.append(
            _item(
                "channel_value" if found["state"] == "proven" else "channel_not_determined",
                found.get("path") or where,
                found.get("line"),
                name,
                channel=channel,
                text=found.get("text"),
            )
        )
    normalisation = proof.get("normalisation")
    if isinstance(normalisation, Mapping) and normalisation.get("state") != "unknown":
        items.append(
            _item(
                "normalisation",
                normalisation.get("path") or where,
                normalisation.get("line"),
                name,
                state=normalisation.get("state"),
            )
        )
    root = proof.get("root")
    if isinstance(root, Mapping) and root.get("state") != "unknown":
        items.append(
            _item(
                "root_binding",
                root.get("path") or where,
                root.get("line"),
                name,
                state=root.get("state"),
                text=root.get("text"),
            )
        )
    for destination in proof.get("destinations") or []:
        if isinstance(destination, Mapping):
            items.append(
                _item(
                    "destination",
                    destination.get("path") or where,
                    destination.get("line"),
                    name,
                    state=destination.get("state"),
                    text=destination.get("text"),
                )
            )
    for value in proof.get("values") or []:
        if isinstance(value, Mapping):
            items.append(
                _item(
                    "value_origin",
                    value.get("path") or where,
                    value.get("line"),
                    name,
                    value_origin=value.get("origin"),
                )
            )
    return items


def _relative(uri: object) -> str | None:
    """A SARIF artifact URI as a path inside the snapshot, or None when it is anything else."""
    if not isinstance(uri, str) or not uri or "://" in uri or uri.startswith(("/", "\\")):
        return None
    path = uri.replace("\\", "/").removeprefix("./")
    return None if ".." in path.split("/") or ":" in path.split("/")[0] else path


def _flow_ends(raw_id: str, finding: Mapping[str, Any]) -> list[dict[str, Any] | None]:
    """The first and the last step of the first code flow of a tool's result.

    Cited only when the last step is at the place the alert itself was reported: the trace
    then names files as the alert does, so the source it names is in the same snapshot tree.
    """
    raw = finding.get("raw_result")
    flows = raw.get("codeFlows") if isinstance(raw, Mapping) else None
    try:
        steps = flows[0]["threadFlows"][0]["locations"]  # type: ignore[index]
    except (IndexError, KeyError, TypeError):
        return []
    if not isinstance(steps, list) or not steps:
        return []

    def place(step: object) -> tuple[str | None, int | None]:
        location = step.get("location") if isinstance(step, Mapping) else None
        physical = location.get("physicalLocation") if isinstance(location, Mapping) else None
        if not isinstance(physical, Mapping):
            return None, None
        artifact = physical.get("artifactLocation")
        uri = artifact.get("uri") if isinstance(artifact, Mapping) else None
        return _relative(uri), _line(physical.get("region"))

    first, last = place(steps[0]), place(steps[-1])
    if last != (finding.get("reported_path"), _line(finding.get("reported_region"))):
        return []
    return [
        _item("flow_source", first[0], first[1], raw_id, steps=len(steps)),
        _item("flow_endpoint", last[0], last[1], raw_id, steps=len(steps)),
    ]


def code_evidence(
    unit: Mapping[str, Any],
    assessment: Mapping[str, Any],
    findings: Mapping[str, Mapping[str, Any]],
    policy: Mapping[str, Any],
) -> list[dict[str, Any]]:
    path = unit.get("path")
    items: list[dict[str, Any] | None] = []
    for raw_id in unit.get("raw_finding_ids") or []:
        finding = findings.get(raw_id) or {}
        items.append(
            _item(
                "alert_region",
                finding.get("reported_path") or path,
                _line(finding.get("reported_region")),
                str(raw_id),
            )
        )
    traced: set[str] = set()
    for claim in assessment.get("finding_evidence") or []:
        if not isinstance(claim, Mapping):
            continue
        for kind, key in (
            ("flow_source", "source_location"),
            ("flow_endpoint", "endpoint_location"),
        ):
            place = claim.get(key)
            if isinstance(place, Mapping):
                found = _item(
                    kind,
                    place.get("path"),
                    _line(place.get("span") or place),
                    str(claim.get("raw_id")),
                    steps=claim.get("trace_length") or None,
                )
                items.append(found)
                if found is not None:
                    traced.add(str(claim.get("raw_id")))
    for raw_id in unit.get("raw_finding_ids") or []:
        # A flow alert whose member records no trace of its own: the ends of the tool's first
        # code flow, taken only when the flow ends where the alert itself was reported.
        if str(raw_id) not in traced:
            items.extend(_flow_ends(str(raw_id), findings.get(raw_id) or {}))
    adjudication: Mapping[str, Any] = assessment.get("adjudication") or {}
    for reason in adjudication.get("reasons") or []:
        if not isinstance(reason, Mapping):
            continue
        for flow in reason.get("flows") or []:
            source = flow.get("source") if isinstance(flow, Mapping) else None
            if isinstance(source, Mapping):
                items.append(
                    _item(
                        "flow_source", source.get("path"), _line(source), str(reason.get("raw_id"))
                    )
                )
    for proof in adjudication.get("evidence") or []:
        if isinstance(proof, Mapping):
            items.extend(_proof_items(path, proof))
    for proof in policy.get("proofs") or []:
        if isinstance(proof, Mapping) and "not_read" not in proof:
            items.extend(_proof_items(path, proof))
    seen: set[tuple[Any, ...]] = set()
    kept: list[dict[str, Any]] = []
    for item in items:
        if item is None:
            continue
        marker = (
            item["kind"],
            item["path"],
            item["line"],
            item["from"],
            item.get("channel"),
            item.get("text"),
        )
        if marker not in seen:
            seen.add(marker)
            kept.append({name: value for name, value in item.items() if value is not None})
    return kept


def traceable(code_evidence: Sequence[Mapping[str, Any]]) -> bool:
    """Whether a removal can be traced: some PROOF of it names a file and a line."""
    return any(item.get("kind") in PROOF_KINDS for item in code_evidence)


def coverage_record(
    steps: Mapping[str, str], files: Mapping[str, str], file_complete: bool | None
) -> dict[str, Any]:
    """Part 6 from the steps behind a unit and, for the partial ones, the state of its file."""
    statuses = set(steps.values())
    if not steps:
        state = UNKNOWN
    elif statuses <= {"completed"}:
        state = COMPLETE
    elif statuses <= {"completed", "partial"}:
        state = PARTIAL
    else:
        state = FAILED
    return {
        "state": state,
        "steps": dict(steps),
        "files": dict(files),
        "file_complete": True if state == COMPLETE else file_complete,
    }


def coverage_known(coverage: Mapping[str, Any]) -> bool:
    """Whether the analysis behind a unit is recorded as having covered it."""
    return bool(coverage.get("steps")) and coverage.get("file_complete") is True


def _conditions(
    adjudication: Mapping[str, Any], policy: Mapping[str, Any], coverage: Mapping[str, Any]
) -> list[dict[str, Any]]:
    conditions: list[dict[str, Any]] = []
    for proof in adjudication.get("evidence") or []:
        if isinstance(proof, Mapping) and isinstance(proof.get("assumptions"), str):
            conditions.append(
                {"kind": "rule_condition", "rule": proof.get("rule"), "text": proof["assumptions"]}
            )
    for assumption in policy.get("assumptions") or []:
        if isinstance(assumption, Mapping):
            conditions.append(
                {
                    "kind": "assumption_must_hold",
                    "id": assumption.get("id"),
                    "applies_to": assumption.get("applies_to"),
                    "declared": bool(assumption.get("declared")),
                }
            )
    for gap in policy.get("gaps") or []:
        conditions.append({"kind": "evidence_missing", "id": gap})
    for proof in policy.get("proofs") or []:
        if not isinstance(proof, Mapping):
            continue
        if "not_read" in proof:
            # The fact could not be read from the source at all: nothing is established.
            conditions.append(
                {
                    "kind": "evidence_missing",
                    "id": f"{proof.get('id')}_not_read",
                    "reason": proof["not_read"],
                }
            )
        for channel, found in (proof.get("channels") or {}).items():
            if isinstance(found, Mapping) and found.get("state") == "unknown":
                conditions.append(
                    {
                        "kind": "evidence_missing",
                        "id": f"execution_input_{channel}_not_determined",
                        "path": found.get("path") or proof.get("path"),
                        "line": found.get("line"),
                        "reason": found.get("reason"),
                    }
                )
    if policy.get("rule_decision") == "filter" and coverage.get("state") == PARTIAL:
        conditions.append(
            {"kind": "file_analysed_in_partial_steps", "files": coverage.get("files")}
        )
    return conditions


def _priority(assessment: Mapping[str, Any], disposition: str) -> dict[str, Any]:
    listing: Mapping[str, Any] = assessment.get("review_list") or {}
    on_list = disposition == "review"
    return {
        # Which list a unit under review is on; a group with one list has no list rule.
        "list": (listing.get("list") or "review") if on_list else None,
        "list_rule": str(listing.get("version") or SINGLE_LIST),
        "list_reason": listing.get("reason"),
        "tier": assessment.get("priority"),
        "tier_reason": assessment.get("reason"),
        "rank": listing.get("rank"),
    }


def build(
    unit: Mapping[str, Any],
    assessment: Mapping[str, Any],
    findings: Mapping[str, Mapping[str, Any]],
    *,
    family: str,
    language: str,
    member: str | None,
    policy_version: str,
    mode: str,
    coverage: Mapping[str, Any],
) -> dict[str, Any]:
    """The dossier of one unit (module docstring). `assessment` is the unit's final assessment;
    its `policy_decision` is the safety policy's record when the policy decided about the unit."""
    adjudication: Mapping[str, Any] = assessment.get("adjudication") or {}
    policy: Mapping[str, Any] = assessment.get("policy_decision") or {}
    disposition = str(assessment.get("disposition", "review"))
    proposed = adjudication.get("status") == "filtered"
    rules = [str(rule) for rule in adjudication.get("rules") or []] if proposed else []
    return {
        "schema": SCHEMA,
        "unit_id": str(unit["unit_id"]),
        "family": family,
        "language": language,
        "member": member,
        "sources": _sources(unit, assessment, findings),
        "location": _location(unit),
        "code_evidence": code_evidence(unit, assessment, findings, policy),
        "conditions": _conditions(adjudication, policy, coverage),
        "assumptions": [dict(item) for item in policy.get("assumptions") or []],
        "coverage": dict(coverage),
        "priority": _priority(assessment, disposition),
        "decision": {
            "final": disposition,
            "rule_proposal": {
                "decision": "filter" if proposed else "keep",
                "rules": rules,
                "kept_because": list(adjudication.get("kept_because") or []),
            },
            "policy": {
                "version": policy_version,
                "mode": mode,
                # Without a proposal to filter there is nothing for the policy to review.
                "decision": policy.get("decision") or "kept",
                "code": policy.get("code") or "rule_kept",
                "state": policy.get("state"),
                "evidence_state": policy.get("evidence_state"),
            },
            "differs_from_rule_proposal": proposed and disposition != "filtered",
        },
    }


def present(dossier: Mapping[str, Any], part: str) -> bool:
    """Whether a part of a dossier is present and not empty (the completeness checker's rule).

    sources: at least one with a tool and a rule. location: a path and a start line.
    code_evidence: at least one item with path and line. conditions, assumptions: a non-empty
    list (empty by design for a unit no rule proposed to filter). coverage: at least one step
    with its status. priority: a list rule and a tier. decision: a final decision and the
    policy's code.
    """
    value = dossier.get(part)
    if part == "sources":
        return any(s.get("tool") and s.get("rule_id") for s in value or [])
    if part == "location":
        return bool(value and value.get("path") and isinstance(value.get("start_line"), int))
    if part == "code_evidence":
        return any(i.get("path") and isinstance(i.get("line"), int) for i in value or [])
    if part in ("conditions", "assumptions"):
        return bool(value)
    if part == "coverage":
        return bool(value and value.get("steps") and value.get("state"))
    if part == "priority":
        return bool(value and value.get("list_rule") and value.get("tier"))
    if part == "decision":
        return bool(value and value.get("final") and (value.get("policy") or {}).get("code"))
    return False
