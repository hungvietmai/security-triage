import uuid
from typing import Any

from fastapi import APIRouter

from app.core.database import SessionDep
from app.core.exceptions import ErrorResponse
from app.workflows.scans.assumption_schemas import Reading, UnitAssumptions
from app.workflows.scans.assumption_service import unit_assumptions
from app.workflows.scans.dependencies import ScanDep
from app.workflows.scans.terms import display_terms

router = APIRouter(tags=["scans"])
NOT_FOUND: dict[int | str, dict[str, Any]] = {
    404: {"model": ErrorResponse, "description": "Not found"}
}


@router.get(
    "/scans/{scan_id}/units/{unit_id}/assumptions",
    response_model=UnitAssumptions,
    responses=NOT_FOUND,
)
def get_unit_assumptions(
    scan: ScanDep, unit_id: uuid.UUID, session: SessionDep, reading: Reading = "posix"
) -> UnitAssumptions:
    """What a unit's filter decision rests on: typed assumptions, gaps and the three-way state.

    Derived when read from the stored decision (filter-assumptions-v1); nothing is stored and no
    decision changes. `reading=strict` also counts the shell a platform chooses for a command
    string (COMSPEC on Windows).
    """
    return UnitAssumptions.model_validate(
        display_terms(unit_assumptions(session, scan, unit_id, reading=reading))
    )
