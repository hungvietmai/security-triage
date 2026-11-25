"""Reason ledger for rule G6 (CWE-22 JavaScript/TypeScript, path-traversal-js-v0.4); no I/O.

G6 (`path_evidence.py`, kept byte for byte) decides per reported place. This ledger takes its
decisions and records, for every alert of every unit, what G6's evidence verified about it:

- **conditions**, each true, false or not evaluated: the detection run and the evidence step
  completed, the alert's rule is one the evidence decides about, the control query reports exactly
  this place and names its call, the evidence query proves the whole path chosen by the server
  (which, in the query, also requires every reported source to be an uploaded file and every multer
  configuration of the database to be proven), and every other path of the call is proven;
- the **scope** the proof covers: the place, the call, the other places of the call and whether each
  is proven;
- the **flows** of the alert (its sources, from the result's `relatedLocations`), each refuted only
  when the whole value at the place is proven;
- the SARIF links: the alert's `raw_id`, and the control and evidence results that were compared;
- the **assumptions** the proof rests on and how far each is checked.

One check G6 does not make is added: a call is covered only when every alert of this member that
lies inside the call's region is refuted. G6 looks only at the places its control query reports,
so a `js/zipslip` alert, or a place whose region the control query does not match, inside the same
call could leave a sibling path filtered. Here that sibling is kept
(`another_alert_in_the_call_not_refuted`). Every other decision is G6's.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from app.triage.adjudicate import (
    FILTERED,
    REASON_NOT_CHECKED,
    REASON_OPEN,
    REASON_REFUTED,
    REVIEW,
    RUN_INCOMPLETE,
)
from app.triage.path_evidence import (
    CALL_NOT_PROVEN,
    EVIDENCE_STEP_FAILED,
    PATH_NOT_EXAMINED,
    PATH_NOT_PROVEN,
    RULE_WITHOUT_EVIDENCE,
    Place,
    _place,
    evidence_index,
)
from app.triage.safety_ledger import source_keys

LEDGER_VERSION = "path-evidence-ledger-v1"
G6_RULE = "G6_JS_SERVER_CHOSEN_PATH"
# Kept: another alert inside the same call is not refuted, though G6 alone would filter this one.
ALERT_IN_CALL_NOT_REFUTED = "another_alert_in_the_call_not_refuted"
KEPT_IN_CALL_DECISION = "F6_KEPT_CALL_NOT_COVERED"

# The proof's assumptions (specification: profiles/path-traversal-js-v0.3/FILTER.md and the pack's
# README). "checked_by_query": the evidence query refuses a proof unless it holds in the database;
# "declared": part of the rule's threat model, not checkable from the code.
ASSUMPTIONS = (
    {
        "id": "A-MULTER-CONFIG",
        "statement": "Mọi cấu hình multer trong database được chứng minh: thư mục đích cố định, "
        "tên tệp một đoạn có phần neo, không preservePath, không middleware tải lên khác, "
        "không mã nào "
        "ghi đè req.file hay vị trí tệp tải lên.",
        "status": "checked_by_query",
    },
    {
        "id": "A-MULTER-VERSION",
        "statement": "Tên gốc của tệp (originalname) chỉ được nhận nguyên khi mọi package.json "
        "khai báo multer ở dải phiên bản dùng busboy 1.x.",
        "status": "checked_by_query",
    },
    {
        "id": "A-UPLOAD-SOURCE",
        "statement": "Mọi nguồn js/path-injection báo tới vị trí là req.file hoặc req.files.",
        "status": "checked_by_query",
    },
    {
        "id": "A-OPERATOR",
        "statement": "Thư mục của máy chủ (__dirname, process.cwd(), os.tmpdir()) và biến môi "
        "trường do người vận hành đặt; truy vấn chỉ kiểm được rằng không mã nào ghi process.env.",
        "status": "declared",
    },
    {
        "id": "A-LIBRARY",
        "statement": "multer và busboy hành xử như mã đã đọc (multer 1.4.5-lts.2 và 2.0.2, busboy "
        "0.2.14, 1.0.0, 1.6.0).",
        "status": "declared",
    },
)

_REASON_KEPT_IN_CALL = (
    "Đường dẫn này được chứng minh do máy chủ chọn, nhưng lời gọi chứa nó còn cảnh báo khác "
    "chưa bị bác bỏ ({others}); bằng chứng chỉ bao phủ một phần lời gọi nên mục được giữ."
)

Finding = Mapping[str, Any]


def _inside(place: Place | None, call: Place | None) -> bool:
    if place is None or call is None or place[0] != call[0]:
        return False
    (sl, sc, el, ec), (csl, csc, cel, cec) = place[1], call[1]
    return (csl, csc) <= (sl, sc) and (el, ec) <= (cel, cec)


def _span(place: Place | None) -> dict[str, Any] | None:
    if place is None:
        return None
    sl, sc, el, ec = place[1]
    return {"path": place[0], "startLine": sl, "startColumn": sc, "endLine": el, "endColumn": ec}


def apply_path_evidence_ledger(
    units: Sequence[Mapping[str, Any]],
    assessments: Sequence[Mapping[str, Any]],
    *,
    findings: Sequence[Finding],
    evidence_findings: Sequence[Finding],
    evidence_status: str | None,
    complete: bool,
    control_rule: str,
    evidence_rule: str,
    filterable_rules: Sequence[str],
) -> list[dict[str, Any]]:
    """G6's assessments of `units`, each with a ledger; a call with an unrefuted alert is kept."""
    by_raw = {finding["raw_id"]: finding for finding in findings}
    examined, proven = evidence_index(
        evidence_findings, control_rule=control_rule, evidence_rule=evidence_rule
    )
    control_ids = {
        _place(f.get("reported_path"), f.get("reported_region")): f["raw_id"]
        for f in evidence_findings
        if f.get("rule_id") == control_rule
    }
    places = {u["unit_id"]: _place(u.get("path"), u.get("reported_region")) for u in units}
    filtered = {a["unit_id"] for a in assessments if a["disposition"] == FILTERED}
    # Every unit of this member whose place lies inside a call, kept or filtered.
    calls: dict[str, Place | None] = {
        unit_id: examined.get(place) if place is not None else None
        for unit_id, place in places.items()
    }
    result = []
    for unit, assessment in zip(units, assessments, strict=True):
        if assessment["unit_id"] != unit["unit_id"]:
            raise ValueError("Units and assessments are not in the same order")
        unit_id = unit["unit_id"]
        place, call = places[unit_id], calls[unit_id]
        siblings = [
            other
            for other in units
            if other["unit_id"] != unit_id and _inside(places[other["unit_id"]], call)
        ]
        unrefuted = [s for s in siblings if s["unit_id"] not in filtered]
        others_in_call = [
            {
                **(_span(places[s["unit_id"]]) or {}),
                "raw_ids": list(s["raw_finding_ids"]),
                "refuted": s["unit_id"] in filtered,
                "examined_by_control_query": places[s["unit_id"]] in examined,
            }
            for s in siblings
        ]
        record = assessment["adjudication"]
        g6_kept = list(record.get("kept_because") or [])
        g6_filtered = unit_id in filtered
        newly_kept = g6_filtered and bool(unrefuted)
        is_proven = place is not None and place in proven
        conditions = {
            "detection_complete": complete,
            "evidence_step_complete": evidence_status == "completed",
            "control_examined_exact_region": (place in examined) if place is not None else False,
            "call_named": call is not None,
            "whole_value_server_chosen": is_proven,
            "every_other_path_in_call_proven": RUN_INCOMPLETE not in g6_kept
            and CALL_NOT_PROVEN not in g6_kept
            if is_proven
            else None,
            "every_alert_in_call_refuted": not unrefuted if call is not None else None,
        }
        entries = []
        for raw_id in unit["raw_finding_ids"]:
            finding = by_raw.get(raw_id, {"raw_id": raw_id, "tool": "codeql", "rule_id": None})
            rule_ok = finding.get("rule_id") in filterable_rules
            if g6_filtered and not newly_kept:
                status, by, code = REASON_REFUTED, G6_RULE, None
            elif newly_kept:
                status, by, code = REASON_OPEN, None, ALERT_IN_CALL_NOT_REFUTED
            elif not complete or EVIDENCE_STEP_FAILED in g6_kept or not rule_ok:
                status, by = REASON_NOT_CHECKED, None
                code = RULE_WITHOUT_EVIDENCE if not rule_ok and complete else g6_kept[0]
            elif PATH_NOT_EXAMINED in g6_kept:
                status, by, code = REASON_NOT_CHECKED, None, PATH_NOT_EXAMINED
            else:
                # Not proven, or proven while another path of the call is not.
                status, by = REASON_OPEN, None
                code = CALL_NOT_PROVEN if CALL_NOT_PROVEN in g6_kept else PATH_NOT_PROVEN
            named = source_keys(finding) or []
            flows = [
                {
                    "source": source,
                    "status": status,
                    "refuted_by": by,
                    "kept_because": code,
                    "evidence_raw_ids": [proven[place]["raw_id"]] if is_proven and place else [],
                }
                for _, source in named
            ]
            entries.append(
                {
                    "raw_id": raw_id,
                    "tool": finding.get("tool", "codeql"),
                    "rule_id": finding.get("rule_id"),
                    "claim_family": "flow",
                    "argument_role": None,
                    "status": status,
                    "refuted_by": by,
                    "kept_because": code,
                    "flows": flows,
                    "evidence_raw_ids": [proven[place]["raw_id"]] if is_proven and place else [],
                    "g6": {
                        "conditions": {**conditions, "rule_covered_by_evidence": rule_ok},
                        "scope": {
                            "place": _span(place),
                            "call": _span(call),
                            "others_in_call": others_in_call,
                        },
                        "control_raw_id": control_ids.get(place) if place is not None else None,
                        "evidence_raw_id": proven[place]["raw_id"] if is_proven and place else None,
                        "evidence_message": proven[place].get("message")
                        if is_proven and place
                        else None,
                        "assumptions": [dict(a) for a in ASSUMPTIONS] if is_proven else [],
                    },
                }
            )
        new_record = {**record, "version": LEDGER_VERSION, "reasons": entries}
        if newly_kept:
            others = ", ".join(raw for s in unrefuted for raw in s["raw_finding_ids"])
            text = _REASON_KEPT_IN_CALL.format(others=others)
            new_record.update(
                status="kept",
                rule=None,
                rules=[],
                kept_because=[ALERT_IN_CALL_NOT_REFUTED],
                reason=text,
                evidence=[],
                examined=(record.get("evidence") or [{}])[0],
            )
            result.append(
                {
                    **assessment,
                    "decision_id": KEPT_IN_CALL_DECISION,
                    "matched_conditions": ["detected", ALERT_IN_CALL_NOT_REFUTED],
                    "reason": text,
                    "disposition": REVIEW,
                    "adjudication": new_record,
                }
            )
            continue
        result.append({**assessment, "adjudication": new_record})
    return result
