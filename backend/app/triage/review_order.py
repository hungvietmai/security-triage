"""Order a review list by the evidence already stored with each unit. Pure; no I/O.

The current order of the review list (the queue order) is the tier of the priority policy
(P1, P2, U, P3, P4), then the unit key. Several families keep every unit at tier U, so within a
tier the order is that of a hash. The evidence order (`evidence-order-v1`, experimental) sorts
the same units by signals read from what the tools reported and what the analysis already
recorded, and keeps the queue order for ties:

- `data_flow`: a tool reported a data-flow path that ends at this unit: one of its alerts has a
  code flow (SARIF `codeFlows`) of at least two locations, from a source to the sink;
- `call_site`: the alert lies on an execution call the locator found (`mapping_status`
  "mapped": a SQL execution call for CWE-89, a command call with a known argument role for
  CWE-78);
- `tools`: the number of tools that reported the unit, a secondary signal only.

No severity, confidence or rule name enters the evidence order; the evaluation compares it with
orders by those (artifacts/ranking-eval). The order does not change what a unit is: its findings,
tier, disposition and filter decision stay as stored, and it is a permutation of its input.
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

EVIDENCE_ORDER = "evidence-order-v1"
# The signals of the evidence order, most important first; fixed before the evaluation.
EVIDENCE_KEYS: tuple[str, ...] = ("data_flow", "call_site", "tools")
SIGNALS = frozenset({"data_flow", "call_site", "tools"})
TOOL_NAMES = {"codeql": "CodeQL", "semgrep": "Semgrep", "bandit": "Bandit"}


@dataclass(frozen=True)
class OrderFinding:
    """One alert of a unit: its tool (codeql, semgrep or bandit) and what an order reads."""

    tool: str
    rule_id: str
    raw_id: str | None
    flow_steps: int = 0


@dataclass(frozen=True)
class OrderItem:
    """One unit of the list, with its 1-based position in the queue order."""

    unit_id: str
    unit_key: str
    queue_position: int
    mapping_status: str
    findings: tuple[OrderFinding, ...]
    predicates: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Ranked:
    item: OrderItem
    position: int
    signals: dict[str, Any]
    reason: str


def tool_of(run_name: str) -> str:
    """The tool of a run name: `bandit-sql-injection` is Bandit, `semgrep-evidence` Semgrep."""
    return run_name.split("-", 1)[0]


def evidence_signals(item: OrderItem) -> dict[str, Any]:
    flow_tools = sorted({f.tool for f in item.findings if f.flow_steps >= 2})
    return {
        "data_flow": bool(flow_tools),
        "data_flow_tools": flow_tools,
        "call_site": item.mapping_status == "mapped",
        "tools": len({f.tool for f in item.findings}),
    }


def _names(tools: Iterable[str]) -> str:
    return ", ".join(TOOL_NAMES.get(t, t) for t in tools)


def evidence_reason(signals: Mapping[str, Any]) -> str:
    parts = []
    if signals["data_flow"]:
        tools = _names(signals["data_flow_tools"])
        parts.append(f"có đường dữ liệu từ nguồn tới vị trí này ({tools})")
    else:
        parts.append("không công cụ nào báo đường dữ liệu tới vị trí này")
    parts.append(
        "cảnh báo nằm trên lời gọi thực thi đã định vị"
        if signals["call_site"]
        else "chưa gắn được cảnh báo với một lời gọi thực thi"
    )
    parts.append(f"{signals['tools']} công cụ cùng báo")
    return "; ".join(parts) + ". Cùng mức bằng chứng thì giữ thứ tự hàng đợi."


def _key(signals: Mapping[str, Any], keys: Sequence[str], position: int) -> tuple[int, ...]:
    return (*(-int(signals[k]) for k in keys), position)


def order_by_evidence(
    items: Sequence[OrderItem], keys: Sequence[str] = EVIDENCE_KEYS
) -> list[Ranked]:
    """The evidence order of `items`: signals in `keys` order, most first; ties keep the queue."""
    if not set(keys) <= SIGNALS:
        raise ValueError("Unknown evidence signal")
    scored = [(item, evidence_signals(item)) for item in items]
    scored.sort(key=lambda pair: _key(pair[1], keys, pair[0].queue_position))
    return [
        Ranked(item=item, position=n, signals=signals, reason=evidence_reason(signals))
        for n, (item, signals) in enumerate(scored, start=1)
    ]
