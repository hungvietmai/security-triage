"""Versioned evidence-backed review lists of a priority member.

A member whose language config names `"review_list": "evidence-list-v1"` splits the units that are
still under review after adjudication and after the review scope into two lists:

- `review`: the unit's priority is P1 or P2. The priority policy gives those tiers only to a unit
  with a flow claim that reaches the located call, or with CodeQL and a screening tool at the same
  call (`app.triage.policy`, decisions D20 and D30).
- `reference`: every other unit under review (U, P3, P4): a pattern rule alone, an alert no located
  call holds, a command proven literal.

With `"review_list": "evidence-list-v2"`, P1/P2 also requires two distinct tools or a non-audit
flow claim. Every marked v2 unit records the tools and non-audit flow rules behind that split.
On an incomplete run, v2 keeps v1's placement without applying the corroboration condition and
records `run_complete: false`; complete runs keep their existing entry shape.

With `"review_list": "evidence-list-py-v1"`, two distinct tools or a non-audit flow claim
qualify at every tier. Missing corroboration fields send a completed-run unit to reference.
An incomplete Python run keeps every review-disposition unit on review and records
`run_complete: false`.

With `"review_list": "evidence-list-py-v2"`, only units in known incomplete files stay on
review; unknown run coverage keeps every review unit. Unaffected entries retain py-v1's bytes.

The split is a statement about which evidence a unit has, not evidence that an alert is false. It
changes neither the disposition nor the priority, the alerts or the adjudication record: a unit on
the reference list is stored, exported and counted as a unit under review, never as filtered and
never as out of scope. A filtered or out-of-scope unit gets no entry. Design:
`docs/plans/pipeline-js.md`, section 5.5, `docs/plans/cwe78-js-corroboration.md`, and
`docs/plans/cwe78-py-both.md`. Stdlib only.
"""

from collections.abc import Mapping, Sequence
from typing import Any, Final

REVIEW_LIST: Final = "review"
REFERENCE_LIST: Final = "reference"
# The tiers each version puts on the review list.
EVIDENCE_LISTS: Final[Mapping[str, frozenset[str]]] = {
    "evidence-list-v1": frozenset({"P1", "P2"}),
    "evidence-list-v2": frozenset({"P1", "P2"}),
    # Every tier: placement depends on corroboration alone, with no tier condition.
    "evidence-list-py-v1": frozenset({"U", "P1", "P2", "P3", "P4"}),
    "evidence-list-py-v2": frozenset({"U", "P1", "P2", "P3", "P4"}),
}
PY_VERSION: Final = "evidence-list-py-v1"
PY_V2_VERSION: Final = "evidence-list-py-v2"
_PY_FILE_INCOMPLETE_REASON: Final = (
    "Danh sách rà: tệp này chưa được mọi công cụ phân tích xong (có công cụ không chạy xong "
    "trên tệp), nên chưa xét được việc có công cụ thứ hai hay truy vấn có luồng dữ liệu xác "
    "nhận; mục được giữ trên danh sách rà."
)
_PY_REVIEW_REASON: Final = (
    "Danh sách rà: có cảnh báo của hai công cụ trở lên, hoặc một truy vấn có luồng dữ liệu "
    "xác nhận lời gọi này."
)
_PY_REFERENCE_REASON: Final = (
    "Danh sách tham khảo: chỉ một công cụ báo mục này và không truy vấn có luồng dữ liệu nào "
    "xác nhận. Mục vẫn đang được rà và được lưu đầy đủ; đây không phải mục đã gạn theo bằng "
    "chứng."
)
_PY_INCOMPLETE_REASON: Final = (
    "Danh sách rà: lượt quét không hoàn tất (có công cụ không chạy xong), nên chưa xét được "
    "việc có công cụ thứ hai hay truy vấn có luồng dữ liệu xác nhận; mục được giữ trên danh "
    "sách rà."
)
_REVIEW: Final = "review"
# The policy's predicates that say which evidence a unit has (app.triage.policy.PREDICATES).
_EVIDENCE_PREDICATES: Final = ("strong_flow", "flow_claim", "agreement", "shell_semantics")
# Why a unit is not on the review list, by tier, in the words of the report.
_MISSING: Final[Mapping[str, str]] = {
    "U": "cảnh báo chưa gắn được vào một lời gọi chạy lệnh đã định vị",
    "P3": "chưa có lời khẳng định luồng dữ liệu tới lời gọi được công cụ khác xác nhận",
    "P4": "chỉ có luật mẫu, hoặc toàn bộ lệnh đã được xác minh là hằng",
}


def split_review_list(
    assessments: Sequence[Mapping[str, Any]],
    *,
    version: str | None,
    complete: bool = True,
    incomplete_units: frozenset[str] | None = None,
    run_unknown: bool = False,
) -> list[dict[str, Any]]:
    """The assessments, each unit under review marked with the list it is on.

    Without a version the assessments are returned as copies, unchanged. An unknown version
    raises `ValueError`. With v2 and `complete=False`, placement follows v1 and entries record
    `run_complete: false` alongside corroboration. The flag has no effect on v1 or no version.
    For py-v2, `incomplete_units` contains unit IDs mapped from incomplete file paths by the
    workflow. None on an incomplete run, or `run_unknown`, keeps every review unit. Otherwise
    only those IDs get `file_complete: false`; all entries reuse py-v1's version and record.
    The two additional arguments have no effect on other versions.
    """
    if version is None:
        return [dict(assessment) for assessment in assessments]
    if version not in EVIDENCE_LISTS:
        raise ValueError(f"Unknown evidence list: {version!r}")
    tiers = EVIDENCE_LISTS[version]
    out: list[dict[str, Any]] = []
    for assessment in assessments:
        if assessment.get("disposition") != _REVIEW:
            out.append(dict(assessment))
            continue
        priority = assessment["priority"]
        if version == PY_V2_VERSION:
            unknown = run_unknown or (not complete and incomplete_units is None)
            py_entry = _py_entry(assessment, not unknown)
            if not unknown and assessment["unit_id"] in (incomplete_units or frozenset()):
                py_entry["list"] = REVIEW_LIST
                py_entry["file_complete"] = False
                py_entry["reason"] = _PY_FILE_INCOMPLETE_REASON
            out.append({**assessment, "review_list": py_entry})
            continue
        if version == PY_VERSION:
            out.append({**assessment, "review_list": _py_entry(assessment, complete)})
            continue
        backed = priority in tiers
        signals = assessment.get("predicate_values", {})
        entry: dict[str, Any] = {
            "version": version,
            "list": REVIEW_LIST if backed else REFERENCE_LIST,
            "priority": priority,
            "evidence": [name for name in _EVIDENCE_PREDICATES if signals.get(name)],
            "reason": reason(priority, backed=backed),
        }
        if version == "evidence-list-v2":
            tools = sorted(set(assessment.get("tools", [])))
            flow_rules = sorted(
                {
                    finding["canonical_rule_id"]
                    for finding in assessment.get("finding_evidence", [])
                    if finding.get("claim_family") == "flow"
                    and finding.get("audit_oriented") is False
                }
            )
            # Missing stored fields cannot establish corroboration, even if the other is present.
            corroborated = (
                "tools" in assessment
                and "finding_evidence" in assessment
                and (len(tools) >= 2 or bool(flow_rules))
            )
            entry["corroboration"] = {"tools": tools, "non_audit_flow_rules": flow_rules}
            if complete:
                backed = backed and corroborated
                entry["list"] = REVIEW_LIST if backed else REFERENCE_LIST
                entry["reason"] = _v2_reason(priority, backed=backed)
            else:
                entry["run_complete"] = False
                if backed:
                    entry["reason"] = (
                        f"Danh sách rà: bậc {priority}; lượt quét không hoàn tất (có công cụ không "
                        "chạy xong), nên chưa xét được việc có công cụ thứ hai hay truy vấn có "
                        "luồng dữ liệu xác nhận; mục được giữ trên danh sách rà như "
                        "evidence-list-v1."
                    )
        out.append({**assessment, "review_list": entry})
    return out


def reason(priority: str, *, backed: bool) -> str:
    if backed:
        return (
            f"Danh sách rà: bậc {priority}, có bằng chứng luồng dữ liệu tới lời gọi "
            "(hoặc CodeQL cùng một công cụ khác)."
        )
    return (
        f"Danh sách tham khảo: bậc {priority}, {_MISSING.get(priority, 'chưa đủ bằng chứng')}. "
        "Mục vẫn đang được rà và được lưu đầy đủ; đây không phải mục đã gạn theo bằng chứng."
    )


def _py_entry(assessment: Mapping[str, Any], complete: bool) -> dict[str, Any]:
    """The `evidence-list-py-v1` record: corroboration decides, whatever the tier."""
    signals = assessment.get("predicate_values", {})
    tools = sorted(set(assessment.get("tools", [])))
    flow_rules = sorted(
        {
            finding["canonical_rule_id"]
            for finding in assessment.get("finding_evidence", [])
            if finding.get("claim_family") == "flow" and finding.get("audit_oriented") is False
        }
    )
    corroborated = (
        "tools" in assessment
        and "finding_evidence" in assessment
        and (len(tools) >= 2 or bool(flow_rules))
    )
    entry: dict[str, Any] = {
        "version": PY_VERSION,
        "list": REVIEW_LIST,
        "priority": assessment["priority"],
        "evidence": [name for name in _EVIDENCE_PREDICATES if signals.get(name)],
        "corroboration": {"tools": tools, "non_audit_flow_rules": flow_rules},
        "reason": _PY_REVIEW_REASON,
    }
    if not complete:
        entry["run_complete"] = False
        entry["reason"] = _PY_INCOMPLETE_REASON
    elif not corroborated:
        entry["list"] = REFERENCE_LIST
        entry["reason"] = _PY_REFERENCE_REASON
    return entry


def _v2_reason(priority: str, *, backed: bool) -> str:
    if backed:
        return (
            f"Danh sách rà: bậc {priority}, có bằng chứng luồng dữ liệu tới lời gọi được một "
            "công cụ thứ hai hoặc một truy vấn có luồng dữ liệu xác nhận."
        )
    if priority in EVIDENCE_LISTS["evidence-list-v2"]:
        return (
            f"Danh sách tham khảo: bậc {priority}, chỉ có lời khẳng định luồng của luật kiểu audit "
            "từ một công cụ; chưa có công cụ thứ hai hay truy vấn có luồng dữ liệu xác nhận cùng "
            "lời gọi. Mục vẫn đang được rà và được lưu đầy đủ; đây không phải mục đã gạn theo "
            "bằng chứng."
        )
    return reason(priority, backed=False)
