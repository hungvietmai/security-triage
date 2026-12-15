"""The review sheet: record a reviewer's verdict on a unit and read the verdicts of a scan.

Verdicts live in their own table (`unit_reviews`) and are only ever added. Nothing the analysis
computes reads them: no filter, list, priority, report count or SARIF suppression.
"""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from app.features.reviews.models import UnitReview
from app.features.scans.models import Scan
from app.features.triage.models import LocationUnit, UnitAssessment
from app.workflows.data_lifecycle import guard
from app.workflows.scans import aggregate, service
from app.workflows.scans.aggregate import RESULT_STATES
from app.workflows.scans.exceptions import ReviewNotAllowed, UnitNotFound
from app.workflows.scans.review_schemas import UnitReviewCreate


def _unit(session: Session, scan: Scan, unit_id: uuid.UUID) -> LocationUnit:
    unit = session.scalar(
        select(LocationUnit)
        .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
        .where(LocationUnit.id == unit_id, *service.result_filters(scan))
    )
    if unit is None:
        raise UnitNotFound()
    return unit


def _read(review: UnitReview, unit_id: uuid.UUID) -> dict[str, Any]:
    return {
        "id": review.id,
        "scan_id": review.scan_id,
        "unit_id": unit_id,
        "unit_key": review.unit_key,
        "verdict": review.verdict,
        "note": review.note,
        "reviewer": review.reviewer,
        "created_at": review.created_at,
    }


def add_review(
    session: Session, scan: Scan, unit_id: uuid.UUID, data: UnitReviewCreate
) -> dict[str, Any]:
    """Record a new current verdict on a unit of a scan that holds a result."""
    if scan.status not in RESULT_STATES:
        raise ReviewNotAllowed()
    guard.ensure_not_trashed(session, scan)
    unit = _unit(session, scan, unit_id)
    # The time is taken here, to the microsecond: the newest verdict is the current one, and a
    # database clock may be coarser (SQLite) or fixed for a transaction (PostgreSQL's now()).
    review = UnitReview(
        scan_id=scan.id,
        unit_key=unit.unit_key,
        created_at=datetime.now(UTC),
        **data.model_dump(),
    )
    session.add(review)
    session.commit()
    session.refresh(review)
    return _read(review, unit.id)


def unit_reviews(session: Session, scan: Scan, unit_id: uuid.UUID) -> dict[str, Any]:
    unit = _unit(session, scan, unit_id)
    reviews = session.scalars(
        select(UnitReview)
        .where(UnitReview.scan_id == scan.id, UnitReview.unit_key == unit.unit_key)
        .order_by(UnitReview.created_at.desc(), UnitReview.id.desc())
    ).all()
    history = [_read(review, unit.id) for review in reviews]
    return {
        "unit_id": unit.id,
        "unit_key": unit.unit_key,
        "current": history[0] if history else None,
        "history": history,
    }


def scan_sheet(session: Session, scan: Scan) -> dict[str, Any]:
    """The current verdict of each reviewed unit of the scan's result, in queue order."""
    current = aggregate.latest_reviews([scan.id])
    rows = session.execute(
        select(
            LocationUnit,
            UnitAssessment.priority,
            UnitAssessment.disposition,
            UnitAssessment.review_list,
            UnitAssessment.evidence["tools"].label("tools"),
            current.c.verdict,
            current.c.note,
            current.c.reviewer,
            current.c.created_at,
        )
        .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
        .join(
            current,
            and_(
                current.c.scan_id == LocationUnit.scan_id,
                current.c.unit_key == LocationUnit.unit_key,
            ),
        )
        .where(*service.result_filters(scan))
        .order_by(service._QUEUE_ORDER, LocationUnit.unit_key)
    ).all()
    single = service.scan_family(scan)
    items = []
    for row in rows:
        unit: LocationUnit = row[0]
        family = unit.analysis_family or single
        items.append(
            {
                "unit_id": unit.id,
                "unit_key": unit.unit_key,
                "path": unit.path,
                "start_line": unit.start_line,
                "analysis_family": family,
                "cwe": service.family_cwe(family),
                "priority": row.priority,
                "disposition": row.disposition,
                "bucket": aggregate.bucket_of(row.disposition, row.review_list),
                "tools": row.tools or [],
                "verdict": row.verdict,
                "note": row.note,
                "reviewer": row.reviewer,
                "reviewed_at": row.created_at,
            }
        )
    scan_rows = aggregate.to_rows(
        session.execute(
            aggregate.scan_rows_statement(any_state=True).where(Scan.id == scan.id)
        ).all()
    )
    units = aggregate.unit_counts(session, scan_rows).get(scan.id, aggregate.empty_counts())
    verdicts = aggregate.verdict_counts(session, scan_rows).get(scan.id, aggregate.empty_verdicts())
    return {
        "scan_id": scan.id,
        "scan_status": scan.status,
        "profile": scan.config.get("profile_id") or scan.config.get("profile"),
        "counts": verdicts | {"units": units["units"], "review_list": units["review"]},
        "items": items,
    }
