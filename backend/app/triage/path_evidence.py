"""Rule G6: filter a CWE-22 JavaScript alert whose whole path CodeQL proves chosen by the server.

The evidence pack rules/codeql/path-traversal-evidence-js-v0.1 runs two queries on the database
the scan already made. Its control query reports every place `js/path-injection` reports, with the
call the path is an argument of as the related location. Its evidence query reports the places
whose whole value it proves built only from constants, numbers, places the server or its operator
choose, random names and the location a proven multer storage gave an upload, and whose every
reported source is an uploaded file.

A unit (one reported place) is filtered only when every condition holds: the detection run and the
evidence step completed; every alert of the unit comes from a rule the evidence may decide about
(`js/path-injection`, never `js/zipslip`); the control query reports exactly that place; the
evidence query reports exactly that place; and every other place the control query reports in the
same call is proven as well, so two arguments of one call are kept or filtered together. Anything
else keeps the unit in the review list with the reason recorded. A filtered unit is never deleted:
its alerts, the rule and the evidence stay with it. Pure: no I/O.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from app.triage.adjudicate import FILTERED, REVIEW, RUN_INCOMPLETE
from app.triage.reconcile import _region, normalized_path

# Decisions of a detection member with a path evidence pack carry this version instead of the
# detection version, so units of members without one keep their bytes.
PATH_EVIDENCE_ADJUDICATION_VERSION = "adjudicate-v0.5"
FILTERED_DECISION = "F6_SERVER_CHOSEN_PATH"
EVIDENCE_TOOL = "codeql-evidence"

# Reasons a unit stays in the review list.
EVIDENCE_STEP_FAILED = "evidence_step_failed"
RULE_WITHOUT_EVIDENCE = "rule_without_path_evidence"
PATH_NOT_EXAMINED = "evidence_query_did_not_examine_this_path"
PATH_NOT_PROVEN = "path_not_proven_server_chosen"
CALL_NOT_PROVEN = "another_path_in_the_call_not_proven"

_KEPT = {
    RUN_INCOMPLETE: "Lượt chạy truy vấn phát hiện chưa hoàn tất nên không gạn cảnh báo nào.",
    EVIDENCE_STEP_FAILED: "Bước chạy truy vấn bằng chứng không hoàn tất nên không đối chiếu được.",
    RULE_WITHOUT_EVIDENCE: "Cảnh báo này đến từ một truy vấn mà gói bằng chứng không xét "
    "(chỉ js/path-injection được xét).",
    PATH_NOT_EXAMINED: "Truy vấn đối chứng của gói bằng chứng không báo đúng vị trí này, nên "
    "không đối chiếu được.",
    PATH_NOT_PROVEN: "Truy vấn bằng chứng không chứng minh được toàn bộ đường dẫn này do máy chủ "
    "chọn.",
    CALL_NOT_PROVEN: "Đường dẫn này được chứng minh, nhưng một đường dẫn khác được báo trong cùng "
    "lời gọi thì không, nên cả lời gọi được giữ lại.",
}
_FILTERED_REASON = (
    "Đã gạn khỏi danh sách rà chính: truy vấn bằng chứng của CodeQL ({evidence_rule}) chứng minh "
    "toàn bộ đường dẫn ở vị trí này chỉ gồm hằng, số, thư mục do máy chủ hoặc người vận hành chọn, "
    "tên ngẫu nhiên và vị trí mà cấu hình lưu tệp đã được chứng minh của multer đặt cho tệp tải "
    "lên; mọi nguồn CodeQL báo tới đây đều là tệp tải lên, và mọi đường dẫn khác được báo trong "
    "cùng lời gọi cũng được chứng minh. Cảnh báo gốc được giữ để xem lại."
)

Corners = tuple[int, int, int, int]
Place = tuple[str | None, Corners]
Finding = Mapping[str, Any]


def _place(path: str | None, region: Mapping[str, Any] | None) -> Place | None:
    span = _region(region)
    if span is None:
        return None
    return normalized_path(path), (
        span["startLine"],
        span["startColumn"],
        span["endLine"],
        span["endColumn"],
    )


def _related_call(finding: Finding) -> Place | None:
    """The call a control result names as its related location, from the raw SARIF result."""
    raw = finding.get("raw_result") or {}
    for related in raw.get("relatedLocations") or []:
        physical = related.get("physicalLocation") or {}
        uri = (physical.get("artifactLocation") or {}).get("uri")
        place = _place(uri, physical.get("region"))
        if place is not None:
            return place
    return None


def evidence_index(
    findings: Sequence[Finding], *, control_rule: str, evidence_rule: str
) -> tuple[dict[Place, Place | None], dict[Place, Finding]]:
    """(examined place -> its call, None when the result names none; proven place -> result)."""
    examined: dict[Place, Place | None] = {}
    proven: dict[Place, Finding] = {}
    for finding in findings:
        place = _place(finding.get("reported_path"), finding.get("reported_region"))
        if place is None:
            continue
        if finding.get("rule_id") == control_rule:
            # Without the call, the other arguments of that call are unknown: never guess.
            examined[place] = _related_call(finding)
        elif finding.get("rule_id") == evidence_rule:
            proven[place] = finding
    return examined, proven


def adjudicate_server_chosen_paths(
    units: Sequence[Mapping[str, Any]],
    assessments: Sequence[Mapping[str, Any]],
    *,
    findings: Sequence[Finding],
    evidence_findings: Sequence[Finding],
    evidence_status: str | None,
    complete: bool,
    rule: str,
    control_rule: str,
    evidence_rule: str,
    filterable_rules: Sequence[str],
    query_sha256: Mapping[str, str],
    evidence_pass: str,
) -> list[dict[str, Any]]:
    """The detection assessments of `units`, each filtered by rule G6 or kept with its reason."""
    by_raw_id = {finding["raw_id"]: finding for finding in findings}
    examined, proven = evidence_index(
        evidence_findings, control_rule=control_rule, evidence_rule=evidence_rule
    )
    places: dict[str, Place | None] = {}
    first: dict[str, str] = {}
    for unit in units:
        places[unit["unit_id"]] = _place(unit.get("path"), unit.get("reported_region"))
        reported = [by_raw_id[raw_id] for raw_id in unit["raw_finding_ids"]]
        place = places[unit["unit_id"]]
        if not complete:
            first[unit["unit_id"]] = RUN_INCOMPLETE
        elif evidence_status != "completed":
            first[unit["unit_id"]] = EVIDENCE_STEP_FAILED
        elif any(finding["rule_id"] not in filterable_rules for finding in reported):
            first[unit["unit_id"]] = RULE_WITHOUT_EVIDENCE
        elif place is None or place not in examined or examined[place] is None:
            first[unit["unit_id"]] = PATH_NOT_EXAMINED
        elif place not in proven:
            first[unit["unit_id"]] = PATH_NOT_PROVEN
    # A call is proven only when every place the control query reports in it is proven and every
    # unit there passed the checks above.
    unproven_calls = {
        call for place, call in examined.items() if place not in proven and call is not None
    }
    unproven_calls |= {
        call
        for unit_id, place in places.items()
        if unit_id in first and place is not None and (call := examined.get(place)) is not None
    }
    decided: list[dict[str, Any]] = []
    for unit, assessment in zip(units, assessments, strict=True):
        if assessment["unit_id"] != unit["unit_id"]:
            raise ValueError("Units and assessments are not in the same order")
        place = places[unit["unit_id"]]
        reason = first.get(unit["unit_id"])
        call = examined.get(place) if place is not None else None
        if reason is None and call in unproven_calls:
            reason = CALL_NOT_PROVEN
        common = {
            "rule": rule,
            "tool": EVIDENCE_TOOL,
            "pass": evidence_pass,
            "control_rule": control_rule,
            "evidence_rule": evidence_rule,
            "query_sha256": dict(query_sha256),
            "evidence_status": evidence_status or "not_run",
            "call": list(call[1]) if call is not None else None,
        }
        predicate_values = {
            **assessment["predicate_values"],
            "evidence_step_completed": evidence_status == "completed",
            "examined_by_control_query": place is not None and place in examined,
            "proven_by_evidence_query": place is not None and place in proven,
        }
        if reason is not None:
            text = assessment["reason"] + " " + _KEPT[reason]
            kept = [RUN_INCOMPLETE] if reason == RUN_INCOMPLETE else [reason]
            decided.append(
                {
                    **assessment,
                    "matched_conditions": ["detected", *kept],
                    "reason": text,
                    "predicate_values": predicate_values,
                    "unknown_fields": ["priority_policy"],
                    "disposition": REVIEW,
                    "adjudication": {
                        "version": PATH_EVIDENCE_ADJUDICATION_VERSION,
                        "status": "kept",
                        "rule": None,
                        "rules": [],
                        "kept_because": kept,
                        "reason": text,
                        "evidence": [],
                        "examined": common,
                    },
                }
            )
            continue
        assert place is not None
        result = proven[place]
        text = _FILTERED_REASON.format(evidence_rule=evidence_rule)
        decided.append(
            {
                **assessment,
                "decision_id": FILTERED_DECISION,
                "matched_conditions": ["detected", "server_chosen_path_proven"],
                "reason": text,
                "predicate_values": predicate_values,
                "unknown_fields": ["priority_policy"],
                "disposition": FILTERED,
                "adjudication": {
                    "version": PATH_EVIDENCE_ADJUDICATION_VERSION,
                    "status": "filtered",
                    "rule": rule,
                    "rules": [rule],
                    "kept_because": [],
                    "reason": text,
                    "evidence": [
                        {
                            **common,
                            "kind": "server_chosen_path_proven",
                            "evidence_raw_id": result["raw_id"],
                            "message": result.get("message"),
                            "refuted_raw_ids": list(unit["raw_finding_ids"]),
                        }
                    ],
                },
            }
        )
    return decided
