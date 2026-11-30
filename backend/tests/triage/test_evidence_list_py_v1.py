"""The Python review list `evidence-list-py-v1`: corroboration alone decides, whatever the tier."""

from typing import Any

import pytest

from app.scanners.profile import ProfileError, check_review_list_language
from app.triage.evidence_list import split_review_list

VERSION = "evidence-list-py-v1"
REVIEW = (
    "Danh sách rà: có cảnh báo của hai công cụ trở lên, hoặc một truy vấn có luồng dữ liệu "
    "xác nhận lời gọi này."
)
REFERENCE = (
    "Danh sách tham khảo: chỉ một công cụ báo mục này và không truy vấn có luồng dữ liệu nào "
    "xác nhận. Mục vẫn đang được rà và được lưu đầy đủ; đây không phải mục đã gạn theo bằng "
    "chứng."
)
INCOMPLETE = (
    "Danh sách rà: lượt quét không hoàn tất (có công cụ không chạy xong), nên chưa xét được "
    "việc có công cụ thứ hai hay truy vấn có luồng dữ liệu xác nhận; mục được giữ trên danh "
    "sách rà."
)


def _finding(rule: str, tool: str, *, flow: bool = False, audit: bool = True) -> dict[str, Any]:
    return {
        "tool": tool,
        "canonical_rule_id": rule,
        "claim_family": "flow" if flow else "audit",
        "audit_oriented": audit,
    }


def _unit(tools: list[str], findings: list[dict[str, Any]], priority: str = "P3") -> dict[str, Any]:
    return {
        "unit_id": "u",
        "disposition": "review",
        "priority": priority,
        "tools": tools,
        "finding_evidence": findings,
    }


def _entry(unit: dict[str, Any], *, complete: bool = True) -> dict[str, Any]:
    (out,) = split_review_list([unit], version=VERSION, complete=complete)
    entry: dict[str, Any] = out["review_list"]
    return entry


def test_two_tools_is_review() -> None:
    unit = _unit(["bandit", "semgrep"], [_finding("a", "bandit"), _finding("b", "semgrep")])
    entry = _entry(unit)
    assert entry["list"] == "review"
    assert entry["reason"] == REVIEW
    assert entry["corroboration"] == {"tools": ["bandit", "semgrep"], "non_audit_flow_rules": []}
    assert "run_complete" not in entry


@pytest.mark.parametrize("priority", ["U", "P1", "P3", "P4"])
def test_non_audit_flow_is_review(priority: str) -> None:
    unit = _unit(["codeql"], [_finding("flow", "codeql", flow=True, audit=False)], priority)
    entry = _entry(unit)
    assert entry["list"] == "review"
    assert entry["reason"] == REVIEW
    assert entry["corroboration"]["non_audit_flow_rules"] == ["flow"]


def test_one_tool_audit_is_reference() -> None:
    entry = _entry(_unit(["bandit"], [_finding("B602", "bandit")]))
    assert entry["list"] == "reference"
    assert entry["reason"] == REFERENCE
    assert entry["priority"] == "P3"


def test_two_rules_of_one_tool_are_one_tool() -> None:
    entry = _entry(_unit(["semgrep"], [_finding("a", "semgrep"), _finding("b", "semgrep")]))
    assert entry["list"] == "reference"


def test_two_semgrep_findings_with_non_audit_flow_is_review() -> None:
    unit = _unit(
        ["semgrep"],
        [_finding("audit", "semgrep"), _finding("flow", "semgrep", flow=True, audit=False)],
    )
    entry = _entry(unit)
    assert entry["list"] == "review"
    assert entry["corroboration"] == {"tools": ["semgrep"], "non_audit_flow_rules": ["flow"]}
    assert entry["reason"] == REVIEW


def test_incomplete_run_with_missing_fields_keeps_review() -> None:
    entry = _entry({"unit_id": "u", "disposition": "review", "priority": "U"}, complete=False)
    assert entry["list"] == "review"
    assert entry["run_complete"] is False
    assert entry["reason"] == INCOMPLETE


def test_missing_fields_are_not_corroborated() -> None:
    bare = {"unit_id": "u", "disposition": "review", "priority": "P3"}
    assert _entry(bare)["list"] == "reference"
    assert _entry({**bare, "tools": ["bandit", "semgrep"]})["list"] == "reference"


def test_incomplete_run_keeps_review() -> None:
    entry = _entry(_unit(["bandit"], [_finding("B602", "bandit")]), complete=False)
    assert entry["list"] == "review"
    assert entry["run_complete"] is False
    assert entry["reason"] == INCOMPLETE


def test_other_dispositions_get_no_entry() -> None:
    unit = {**_unit(["bandit"], []), "disposition": "filtered"}
    (out,) = split_review_list([unit], version=VERSION)
    assert "review_list" not in out


def test_v1_v2_unchanged() -> None:
    unit = _unit(["semgrep"], [_finding("a", "semgrep", flow=True)], "P2")
    (v1,) = split_review_list([unit], version="evidence-list-v1")
    assert v1["review_list"] == {
        "version": "evidence-list-v1",
        "list": "review",
        "priority": "P2",
        "evidence": [],
        "reason": (
            "Danh sách rà: bậc P2, có bằng chứng luồng dữ liệu tới lời gọi "
            "(hoặc CodeQL cùng một công cụ khác)."
        ),
    }
    (v2,) = split_review_list([unit], version="evidence-list-v2")
    assert v2["review_list"]["list"] == "reference"
    assert v2["review_list"]["corroboration"] == {"tools": ["semgrep"], "non_audit_flow_rules": []}


def test_profile_refuses_py_list_on_javascript_and_v2_on_python() -> None:
    check_review_list_language("evidence-list-py-v1", "python")
    check_review_list_language("evidence-list-v1", "javascript")
    check_review_list_language("evidence-list-v2", "javascript")
    with pytest.raises(ProfileError, match="python"):
        check_review_list_language("evidence-list-py-v1", "javascript")
    with pytest.raises(ProfileError, match="javascript"):
        check_review_list_language("evidence-list-v2", "python")
    with pytest.raises(ProfileError, match="javascript"):
        check_review_list_language("evidence-list-v1", "python")
