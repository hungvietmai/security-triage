"""Read what the review order needs from the database, a few queries for a whole list of units.

`order_items` turns units, already in queue order, into the inputs of `app.triage.review_order`.
The API's evidence order and the offline evaluation both call it, so they rank the same inputs.
"""

import uuid
from collections.abc import Sequence
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.features.findings.models import Finding
from app.features.scans.models import ToolRun
from app.features.triage.models import LocationUnit, UnitAssessment, UnitFinding
from app.triage.review_order import OrderFinding, OrderItem, tool_of

_CHUNK = 500


def _flow_steps(code_flows: Any) -> int:
    """The most locations in one thread flow of a result's `codeFlows`; 0 when it has none."""
    if not isinstance(code_flows, list):
        return 0
    return max(
        (
            len(thread.get("locations") or [])
            for flow in code_flows
            if isinstance(flow, dict)
            for thread in flow.get("threadFlows") or []
            if isinstance(thread, dict)
        ),
        default=0,
    )


def _chunks(ids: Sequence[uuid.UUID]) -> list[Sequence[uuid.UUID]]:
    return [ids[i : i + _CHUNK] for i in range(0, len(ids), _CHUNK)]


def order_items(session: Session, units: Sequence[LocationUnit]) -> list[OrderItem]:
    """The order inputs of `units`, which must be given in queue order (positions start at 1)."""
    ids = [unit.id for unit in units]
    findings: dict[uuid.UUID, list[OrderFinding]] = {}
    predicates: dict[uuid.UUID, Any] = {}
    for chunk in _chunks(ids):
        for unit_id, run, rule_id, raw_id, flows in session.execute(
            select(
                UnitFinding.unit_id,
                ToolRun.tool,
                Finding.rule_id,
                Finding.evidence["raw_id"],
                Finding.evidence["raw_result"]["codeFlows"],
            )
            .join(Finding, Finding.id == UnitFinding.finding_id)
            .join(ToolRun, ToolRun.id == Finding.tool_run_id)
            .where(UnitFinding.unit_id.in_(chunk))
            .order_by(UnitFinding.unit_id, ToolRun.tool, Finding.result_index)
        ):
            findings.setdefault(unit_id, []).append(
                OrderFinding(
                    tool=tool_of(run),
                    rule_id=rule_id,
                    raw_id=raw_id if isinstance(raw_id, str) else None,
                    flow_steps=_flow_steps(flows),
                )
            )
        for unit_id, values in session.execute(
            select(UnitAssessment.unit_id, UnitAssessment.evidence["predicate_values"]).where(
                UnitAssessment.unit_id.in_(chunk)
            )
        ):
            predicates[unit_id] = values if isinstance(values, dict) else {}
    return [
        OrderItem(
            unit_id=str(unit.id),
            unit_key=unit.unit_key,
            queue_position=n,
            mapping_status=unit.mapping_status,
            findings=tuple(findings.get(unit.id, ())),
            predicates=predicates.get(unit.id, {}),
        )
        for n, unit in enumerate(units, start=1)
    ]
