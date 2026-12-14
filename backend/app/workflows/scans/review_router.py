"""The review sheet endpoints: a reviewer records verdicts on the units of a scan's result.

A verdict is a person's conclusion. It is stored apart (`unit_reviews`) and nothing the analysis
computes reads it.
"""

import uuid
from typing import Any

from fastapi import APIRouter, status

from app.core.database import SessionDep
from app.core.exceptions import ErrorResponse
from app.workflows.scans import review_service
from app.workflows.scans.dependencies import ScanDep
from app.workflows.scans.review_schemas import (
    ScanReviewSheet,
    UnitReviewCreate,
    UnitReviewHistory,
    UnitReviewRead,
)

router = APIRouter(tags=["reviews"])
NOT_FOUND: dict[int | str, dict[str, Any]] = {
    404: {"model": ErrorResponse, "description": "Not found"}
}


@router.post(
    "/scans/{scan_id}/units/{unit_id}/reviews",
    response_model=UnitReviewRead,
    status_code=status.HTTP_201_CREATED,
    responses={
        **NOT_FOUND,
        409: {"model": ErrorResponse, "description": "The scan holds no result to review"},
    },
)
def create_unit_review(
    scan: ScanDep, unit_id: uuid.UUID, payload: UnitReviewCreate, session: SessionDep
) -> UnitReviewRead:
    """Record the reviewer's verdict on a unit; it becomes the unit's current verdict and the
    earlier ones stay as its history. Only a completed or partial scan's units can be reviewed."""
    return UnitReviewRead.model_validate(review_service.add_review(session, scan, unit_id, payload))


@router.get(
    "/scans/{scan_id}/units/{unit_id}/reviews",
    response_model=UnitReviewHistory,
    responses=NOT_FOUND,
)
def get_unit_reviews(scan: ScanDep, unit_id: uuid.UUID, session: SessionDep) -> UnitReviewHistory:
    """The unit's current verdict and its history, newest first."""
    return UnitReviewHistory.model_validate(review_service.unit_reviews(session, scan, unit_id))


@router.get("/scans/{scan_id}/reviews", response_model=ScanReviewSheet, responses=NOT_FOUND)
def get_scan_review_sheet(scan: ScanDep, session: SessionDep) -> ScanReviewSheet:
    """The scan's review sheet: every reviewed unit with its current verdict, in queue order, and
    the counts of verdicts (also on the main review list)."""
    return ScanReviewSheet.model_validate(review_service.scan_sheet(session, scan))
