"""Read a unit's stored decision and derive its typed assumptions; reads only, writes nothing."""

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.features.scans.models import Scan
from app.features.triage.models import LocationUnit, UnitAssessment
from app.triage.filter_assumptions import derive
from app.workflows.scans import service
from app.workflows.scans.assumption_schemas import Reading
from app.workflows.scans.exceptions import UnitNotFound


def unit_assumptions(
    session: Session, scan: Scan, unit_id: uuid.UUID, *, reading: Reading = "posix"
) -> dict[str, Any]:
    """The derived view of one unit of `scan` (`app.triage.filter_assumptions.derive`)."""
    row = session.execute(
        select(
            LocationUnit.id,
            LocationUnit.analysis_family,
            UnitAssessment.disposition,
            UnitAssessment.evidence["adjudication"].label("adjudication"),
        )
        .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
        .where(LocationUnit.id == unit_id, *service.result_filters(scan))
    ).one_or_none()
    if row is None:
        raise UnitNotFound()
    family = row.analysis_family or service.scan_family(scan)
    derived = derive(row.adjudication, disposition=row.disposition, family=family, reading=reading)
    return {"unit_id": row.id, "disposition": row.disposition, **derived}
