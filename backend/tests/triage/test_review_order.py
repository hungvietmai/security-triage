"""Edge rules of the evidence order (`app.triage.review_order`) the scan tests do not reach.

The scan-level behaviour (default order of multi-cwe-v0.14, same units and decisions as v0.13,
paging, SARIF traceability) is in tests/workflows/scans/test_review_order_scan.py.
"""

import pytest

from app.scanners.profile import REVIEW_ORDERS
from app.triage.review_order import (
    EVIDENCE_KEYS,
    EVIDENCE_ORDER,
    OrderFinding,
    OrderItem,
    order_by_evidence,
    tool_of,
)


def _item(position: int, *, mapped: bool = False, flows: tuple[int, ...] = (), tools=("semgrep",)):
    findings = [OrderFinding(tool=t, rule_id="r", raw_id=f"{t}:0:{position}") for t in tools]
    findings += [
        OrderFinding(tool="codeql", rule_id="q", raw_id=f"codeql:0:{position}", flow_steps=s)
        for s in flows
    ]
    return OrderItem(
        unit_id=f"u{position}",
        unit_key=f"k{position}",
        queue_position=position,
        mapping_status="mapped" if mapped else "unmapped",
        findings=tuple(findings),
    )


def test_the_order_is_a_permutation_with_the_queue_breaking_ties():
    items = [_item(n) for n in range(1, 6)]
    ranked = order_by_evidence(items)
    assert [r.item.queue_position for r in ranked] == [1, 2, 3, 4, 5]
    assert [r.position for r in ranked] == [1, 2, 3, 4, 5]


def test_a_data_flow_comes_first_then_a_located_call_then_the_number_of_tools():
    items = [
        _item(1, tools=("bandit", "semgrep")),
        _item(2, mapped=True),
        _item(3, flows=(4,)),
        _item(4, mapped=True, tools=("bandit", "semgrep")),
    ]
    assert [r.item.queue_position for r in order_by_evidence(items)] == [3, 4, 2, 1]


def test_a_one_location_flow_is_not_a_path_from_a_source():
    items = [_item(1), _item(2, flows=(1,)), _item(3, flows=(2,))]
    ranked = order_by_evidence(items)
    assert ranked[0].item.queue_position == 3
    assert ranked[0].signals["data_flow_tools"] == ["codeql"]
    assert not next(r for r in ranked if r.item.queue_position == 2).signals["data_flow"]


def test_a_bandit_only_alert_outside_any_call_goes_after_located_calls():
    """The known cost of the order (PROTOCOL-RANKING.md, section 7): such an item loses places."""
    items = [_item(1, tools=("bandit",)), _item(2, mapped=True), _item(3, mapped=True)]
    ranked = order_by_evidence(items)
    assert [r.item.queue_position for r in ranked] == [2, 3, 1]
    assert "chưa gắn được cảnh báo với một lời gọi thực thi" in ranked[-1].reason


def test_every_place_has_a_reason_naming_its_signals():
    ranked = order_by_evidence([_item(1, mapped=True, flows=(3,), tools=("bandit", "codeql"))])
    reason = ranked[0].reason
    assert "có đường dữ liệu từ nguồn tới vị trí này (CodeQL)" in reason
    assert "cảnh báo nằm trên lời gọi thực thi đã định vị" in reason
    assert "2 công cụ cùng báo" in reason


def test_unknown_signals_are_refused():
    with pytest.raises(ValueError):
        order_by_evidence([_item(1)], keys=("severity",))


def test_run_names_of_member_passes_name_their_tool():
    assert [tool_of(n) for n in ("bandit-sql-injection", "semgrep-evidence", "codeql")] == [
        "bandit",
        "semgrep",
        "codeql",
    ]


def test_the_profile_loader_accepts_exactly_this_order():
    assert REVIEW_ORDERS == {EVIDENCE_ORDER}
    assert EVIDENCE_KEYS == ("data_flow", "call_site", "tools")
