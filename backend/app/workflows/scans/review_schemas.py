"""API models of the review sheet: a reviewer's verdicts on the units of a scan."""

import uuid
from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, Field

from app.core.schemas import BlankToNone, InputSchema
from app.workflows.scans.listing_schemas import Verdict, VerdictCounts
from app.workflows.scans.schemas import Disposition, FamilyName, ScanStatus, Tier

NOTE_MAX = 4000
REVIEWER_MAX = 120


class UnitReviewCreate(InputSchema):
    verdict: Verdict = Field(
        description="confirmed: a real weakness; false_positive: not one; uncertain: looked at, "
        "no conclusion yet"
    )
    note: Annotated[str | None, Field(max_length=NOTE_MAX), BlankToNone] = None
    reviewer: Annotated[str | None, Field(max_length=REVIEWER_MAX), BlankToNone] = None


class UnitReviewRead(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    unit_id: uuid.UUID
    unit_key: str
    verdict: Verdict
    note: str | None
    reviewer: str | None
    created_at: datetime


class UnitReviewHistory(BaseModel):
    """A unit's current verdict and every earlier one, newest first."""

    unit_id: uuid.UUID
    unit_key: str
    current: UnitReviewRead | None
    history: list[UnitReviewRead]


class ReviewSheetItem(BaseModel):
    """The current verdict on one unit, with where the unit is and how the analysis placed it."""

    unit_id: uuid.UUID
    unit_key: str
    path: str | None
    start_line: int | None
    analysis_family: FamilyName | None
    cwe: str | None
    priority: Tier
    disposition: Disposition
    bucket: str = Field(
        description="The list the unit sits on: review, reference, filtered or out_of_scope"
    )
    tools: list[str]
    verdict: Verdict
    note: str | None
    reviewer: str | None
    reviewed_at: datetime


class ReviewSheetCounts(VerdictCounts):
    units: int = Field(description="Units of the scan's result")
    review_list: int = Field(description="Units on the main review list")


class ScanReviewSheet(BaseModel):
    """The review sheet of a scan: the current verdict of each reviewed unit, in queue order.

    Verdicts are a reviewer's conclusions. No filter, list, priority, report count or SARIF
    suppression reads them.
    """

    scan_id: uuid.UUID
    scan_status: ScanStatus
    profile: str | None
    counts: ReviewSheetCounts
    items: list[ReviewSheetItem]
