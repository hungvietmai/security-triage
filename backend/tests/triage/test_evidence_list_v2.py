"""Corroboration boundaries of the opt-in JavaScript review list, using stored entry shapes."""

from copy import deepcopy
from typing import Any

import pytest

from app.scanners.profile import REVIEW_LISTS
from app.triage.evidence_list import EVIDENCE_LISTS, split_review_list

VERSION = "evidence-list-v2"
_REVIEW_REASON = (
    "Danh sách rà: bậc {priority}, có bằng chứng luồng dữ liệu tới lời gọi được một công cụ "
    "thứ hai hoặc một truy vấn có luồng dữ liệu xác nhận."
)
_REFERENCE_REASON = (
    "Danh sách tham khảo: bậc {priority}, chỉ có lời khẳng định luồng của luật kiểu audit từ một "
    "công cụ; chưa có công cụ thứ hai hay truy vấn có luồng dữ liệu xác nhận cùng lời gọi. "
    "Mục vẫn đang được rà và được lưu đầy đủ; đây không phải mục đã gạn theo bằng chứng."
)
_INCOMPLETE_REASON = (
    "Danh sách rà: bậc {priority}; lượt quét không hoàn tất (có công cụ không chạy xong), "
    "nên chưa xét được việc có công cụ thứ hai hay truy vấn có luồng dữ liệu xác nhận; "
    "mục được giữ trên danh sách rà như evidence-list-v1."
)
_LEGACY_REVIEW_REASON = (
    "Danh sách rà: bậc {priority}, có bằng chứng luồng dữ liệu tới lời gọi "
    "(hoặc CodeQL cùng một công cụ khác)."
)
_LEGACY_REFERENCE_REASONS = {
    "U": (
        "Danh sách tham khảo: bậc U, cảnh báo chưa gắn được vào một lời gọi chạy lệnh đã định vị. "
        "Mục vẫn đang được rà và được lưu đầy đủ; đây không phải mục đã gạn theo bằng chứng."
    ),
    "P3": (
        "Danh sách tham khảo: bậc P3, chưa có lời khẳng định luồng dữ liệu tới lời gọi được "
        "công cụ khác xác nhận. Mục vẫn đang được rà và được lưu đầy đủ; "
        "đây không phải mục đã gạn theo bằng chứng."
    ),
    "P4": (
        "Danh sách tham khảo: bậc P4, chỉ có luật mẫu, hoặc toàn bộ lệnh đã được xác minh là hằng. "
        "Mục vẫn đang được rà và được lưu đầy đủ; đây không phải mục đã gạn theo bằng chứng."
    ),
}


def _finding(
    rule: str,
    *,
    tool: str = "semgrep",
    claim_family: str = "flow",
    audit_oriented: object = True,
) -> dict[str, Any]:
    return {
        "tool": tool,
        "canonical_rule_id": rule,
        "claim_family": claim_family,
        "audit_oriented": audit_oriented,
    }


def _assessment(
    *findings: dict[str, Any], priority: str = "P2", disposition: str = "review"
) -> dict[str, Any]:
    return {
        "unit_id": f"unit-{priority}-{disposition}",
        "tools": sorted({finding["tool"] for finding in findings}),
        "finding_evidence": list(findings),
        "priority": priority,
        "disposition": disposition,
        "predicate_values": {
            "strong_flow": False,
            "flow_claim": True,
            "agreement": False,
            "shell_semantics": True,
        },
        "adjudication": {"decision": "kept", "reasons": [{"status": "open"}]},
    }


def _assert_list(
    assessment: dict[str, Any], expected_list: str, *, tools: list[str], rules: list[str]
) -> None:
    before = deepcopy(assessment)
    (after,) = split_review_list([assessment], version=VERSION)
    assert assessment == before
    assert after is not assessment
    assert {key: value for key, value in after.items() if key != "review_list"} == before
    priority = assessment["priority"]
    expected_reason = (_REVIEW_REASON if expected_list == "review" else _REFERENCE_REASON).format(
        priority=priority
    )
    if priority in _LEGACY_REFERENCE_REASONS:
        expected_reason = _LEGACY_REFERENCE_REASONS[priority]
    assert after["review_list"] == {
        "version": VERSION,
        "list": expected_list,
        "priority": priority,
        "evidence": ["flow_claim", "shell_semantics"],
        "corroboration": {"tools": tools, "non_audit_flow_rules": rules},
        "reason": expected_reason,
    }
    assert "\n" not in expected_reason and "\r" not in expected_reason


def test_v2_is_registered_with_the_same_top_tiers() -> None:
    assert VERSION in REVIEW_LISTS
    assert EVIDENCE_LISTS[VERSION] == frozenset({"P1", "P2"})
    assert set(REVIEW_LISTS) == set(EVIDENCE_LISTS)


@pytest.mark.parametrize("priority", ["P1", "P2"])
def test_dcp_alone_is_reference(priority: str) -> None:
    before = _assessment(_finding("detect-child-process"), priority=priority)
    _assert_list(before, "reference", tools=["semgrep"], rules=[])


@pytest.mark.parametrize("priority", ["P1", "P2"])
def test_dcp_with_spawn_shell_true_is_reference(priority: str) -> None:
    before = _assessment(
        _finding("detect-child-process"),
        _finding("spawn-shell-true", claim_family="audit"),
        priority=priority,
    )
    _assert_list(before, "reference", tools=["semgrep"], rules=[])


@pytest.mark.parametrize("priority", ["P1", "P2"])
def test_dcp_with_promisified_exec_is_reference(priority: str) -> None:
    before = _assessment(
        _finding("detect-child-process"),
        _finding("st-js-promisified-exec", claim_family="audit"),
        priority=priority,
    )
    _assert_list(before, "reference", tools=["semgrep"], rules=[])


@pytest.mark.parametrize("priority", ["P1", "P2"])
def test_dcp_with_dangerous_spawn_shell_is_review(priority: str) -> None:
    before = _assessment(
        _finding("detect-child-process"),
        _finding("dangerous-spawn-shell", audit_oriented=False),
        priority=priority,
    )
    _assert_list(before, "review", tools=["semgrep"], rules=["dangerous-spawn-shell"])


@pytest.mark.parametrize("priority", ["P1", "P2"])
def test_dcp_with_eslint_is_review(priority: str) -> None:
    before = _assessment(
        _finding("detect-child-process"),
        _finding("security/detect-child-process", tool="eslint", claim_family="audit"),
        priority=priority,
    )
    _assert_list(before, "review", tools=["eslint", "semgrep"], rules=[])


@pytest.mark.parametrize("priority", ["P1", "P2"])
@pytest.mark.parametrize(
    "rule",
    [
        "js/command-line-injection",
        "js/shell-command-constructed-from-input",
        "st/cwe-78-js/mcp-command-injection",
    ],
)
def test_any_audit_with_codeql_is_review(priority: str, rule: str) -> None:
    before = _assessment(
        _finding("st-js-promisified-exec", claim_family="audit"),
        _finding(rule, tool="codeql", audit_oriented=False),
        priority=priority,
    )
    _assert_list(before, "review", tools=["codeql", "semgrep"], rules=[rule])


@pytest.mark.parametrize("priority", ["P1", "P2"])
def test_mcp_query_alone_is_review(priority: str) -> None:
    rule = "st/cwe-78-js/mcp-command-injection"
    before = _assessment(_finding(rule, tool="codeql", audit_oriented=False), priority=priority)
    _assert_list(before, "review", tools=["codeql"], rules=[rule])


@pytest.mark.parametrize("priority", ["U", "P3", "P4"])
def test_lower_tiers_remain_reference_with_the_v1_sentence(priority: str) -> None:
    before = _assessment(
        _finding("detect-child-process"),
        _finding("js/command-line-injection", tool="codeql", audit_oriented=False),
        priority=priority,
    )
    _assert_list(
        before, "reference", tools=["codeql", "semgrep"], rules=["js/command-line-injection"]
    )


@pytest.mark.parametrize("priority", ["P1", "P2"])
@pytest.mark.parametrize("tools", [["semgrep", "semgrep"], []])
def test_repeated_or_empty_tools_do_not_corroborate(priority: str, tools: list[str]) -> None:
    before = _assessment(_finding("detect-child-process"), priority=priority)
    before["tools"] = tools
    _assert_list(before, "reference", tools=sorted(set(tools)), rules=[])


@pytest.mark.parametrize("disposition", ["filtered", "out_of_scope"])
@pytest.mark.parametrize("priority", ["P1", "P2", "U", "P3", "P4"])
def test_non_review_dispositions_are_copied_unchanged(disposition: str, priority: str) -> None:
    before = _assessment(
        _finding("dangerous-spawn-shell", audit_oriented=False),
        priority=priority,
        disposition=disposition,
    )
    snapshot = deepcopy(before)
    (after,) = split_review_list([before], version=VERSION)
    assert before == snapshot and after == snapshot
    assert after is not before
    assert "review_list" not in after


@pytest.mark.parametrize(
    "missing", [("tools",), ("finding_evidence",), ("tools", "finding_evidence")]
)
def test_missing_fields_cannot_corroborate(missing: tuple[str, ...]) -> None:
    before = _assessment(
        _finding("detect-child-process"),
        _finding("js/command-line-injection", tool="codeql", audit_oriented=False),
    )
    for field in missing:
        del before[field]
    _assert_list(
        before,
        "reference",
        tools=[] if "tools" in missing else ["codeql", "semgrep"],
        rules=[] if "finding_evidence" in missing else ["js/command-line-injection"],
    )


def test_corroboration_is_sorted_distinct_and_uses_claim_fields() -> None:
    before = _assessment(
        _finding("z-custom-flow", audit_oriented=False),
        _finding("a-custom-flow", tool="codeql", audit_oriented=False),
        _finding("z-custom-flow", audit_oriented=False),
        _finding("non-flow", claim_family="audit", audit_oriented=False),
        _finding("audit-flow"),
    )
    before["tools"] = ["semgrep", "codeql", "semgrep"]
    _assert_list(
        before, "review", tools=["codeql", "semgrep"], rules=["a-custom-flow", "z-custom-flow"]
    )


@pytest.mark.parametrize("audit_oriented", [True, None, 0, "false"])
def test_non_audit_requires_explicit_false(audit_oriented: object) -> None:
    before = _assessment(_finding("custom-flow", audit_oriented=audit_oriented))
    _assert_list(before, "reference", tools=["semgrep"], rules=[])


@pytest.mark.parametrize("missing", ["audit_oriented", "claim_family"])
def test_incomplete_claims_cannot_supply_non_audit_flow(missing: str) -> None:
    finding = _finding("custom-flow", audit_oriented=False)
    del finding[missing]
    _assert_list(_assessment(finding), "reference", tools=["semgrep"], rules=[])


def test_a_non_flow_claim_with_false_audit_flag_does_not_corroborate() -> None:
    before = _assessment(_finding("custom-audit", claim_family="audit", audit_oriented=False))
    _assert_list(before, "reference", tools=["semgrep"], rules=[])


def test_distinct_tools_come_from_the_assessment() -> None:
    before = _assessment(
        _finding("detect-child-process"),
        _finding("security/detect-child-process", tool="eslint", claim_family="audit"),
    )
    before["tools"] = ["semgrep"]
    _assert_list(before, "reference", tools=["semgrep"], rules=[])
    before["finding_evidence"] = [_finding("detect-child-process")]
    before["tools"] = ["semgrep", "eslint"]
    _assert_list(before, "review", tools=["eslint", "semgrep"], rules=[])


@pytest.mark.parametrize("priority", ["P1", "P2", "U", "P3", "P4"])
@pytest.mark.parametrize("corroborated", [False, True])
def test_incomplete_v2_run_uses_v1_placement_and_records_corroboration(
    priority: str, corroborated: bool
) -> None:
    findings = [_finding("detect-child-process")]
    if corroborated:
        findings.append(_finding("js/command-line-injection", tool="codeql", audit_oriented=False))
    before = _assessment(*findings, priority=priority)
    snapshot = deepcopy(before)
    (after,) = split_review_list([before], version=VERSION, complete=False)
    assert before == snapshot
    assert after is not before
    assert {key: value for key, value in after.items() if key != "review_list"} == snapshot
    assert after["review_list"] == {
        "version": VERSION,
        "list": "review" if priority in {"P1", "P2"} else "reference",
        "priority": priority,
        "evidence": ["flow_claim", "shell_semantics"],
        "corroboration": {
            "tools": ["codeql", "semgrep"] if corroborated else ["semgrep"],
            "non_audit_flow_rules": ["js/command-line-injection"] if corroborated else [],
        },
        "reason": (
            _INCOMPLETE_REASON.format(priority=priority)
            if priority in {"P1", "P2"}
            else _LEGACY_REFERENCE_REASONS[priority]
        ),
        "run_complete": False,
    }


@pytest.mark.parametrize("priority", ["P1", "P2", "U", "P3", "P4"])
@pytest.mark.parametrize("corroborated", [False, True])
def test_explicit_complete_v2_keeps_default_records(priority: str, corroborated: bool) -> None:
    before = _assessment(
        _finding("custom-flow", audit_oriented=not corroborated), priority=priority
    )
    default = split_review_list([before], version=VERSION)
    assert split_review_list([before], version=VERSION, complete=True) == default
    assert "run_complete" not in default[0]["review_list"]
    _assert_list(
        before,
        "review" if priority in {"P1", "P2"} and corroborated else "reference",
        tools=["semgrep"],
        rules=["custom-flow"] if corroborated else [],
    )


@pytest.mark.parametrize("complete", [True, False])
def test_v1_keeps_its_complete_records_on_the_same_input_as_v2(complete: bool) -> None:
    priorities = ["P1", "P2", "U", "P3", "P4"]
    before = [_assessment(_finding("detect-child-process"), priority=p) for p in priorities]
    snapshot = deepcopy(before)
    expected = []
    for assessment, priority in zip(before, priorities, strict=True):
        high = priority in {"P1", "P2"}
        expected.append(
            {
                **assessment,
                "review_list": {
                    "version": "evidence-list-v1",
                    "list": "review" if high else "reference",
                    "priority": priority,
                    "evidence": ["flow_claim", "shell_semantics"],
                    "reason": (
                        _LEGACY_REVIEW_REASON.format(priority=priority)
                        if high
                        else _LEGACY_REFERENCE_REASONS[priority]
                    ),
                },
            }
        )
    assert split_review_list(before, version="evidence-list-v1", complete=complete) == expected
    after_v2 = split_review_list(before, version=VERSION)
    assert all(item["review_list"]["list"] == "reference" for item in after_v2)
    assert split_review_list(before, version="evidence-list-v1", complete=complete) == expected
    assert all("corroboration" not in item["review_list"] for item in expected)
    assert before == snapshot


@pytest.mark.parametrize("complete", [True, False])
def test_without_a_version_entries_are_copies_and_unknown_versions_are_refused(
    complete: bool,
) -> None:
    before = _assessment(_finding("detect-child-process"))
    (after,) = split_review_list([before], version=None, complete=complete)
    assert after == before and after is not before
    with pytest.raises(ValueError, match="Unknown evidence list"):
        split_review_list([before], version="evidence-list-v999")


def test_empty_input_still_validates_the_version() -> None:
    assert split_review_list([], version=VERSION) == []
    with pytest.raises(ValueError, match="Unknown evidence list"):
        split_review_list([], version="evidence-list-v999")
