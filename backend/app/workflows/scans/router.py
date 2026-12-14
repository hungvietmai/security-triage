import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, status

from app.core.config import get_settings
from app.core.database import SessionDep, get_or_raise
from app.core.exceptions import ErrorResponse
from app.core.pagination import PageParamsDep, PageResult
from app.features.projects.dependencies import ProjectDep
from app.features.scans.models import Scan
from app.workflows.scans import compare, report, service
from app.workflows.scans.dependencies import ScanDep
from app.workflows.scans.exceptions import ScanNotFound
from app.workflows.scans.lifecycle import enqueue
from app.workflows.scans.schemas import (
    Disposition,
    FamilyName,
    ReviewListName,
    ReviewOrder,
    SarifLog,
    ScanAccepted,
    ScanComparison,
    ScanCreate,
    ScanRead,
    ScanReport,
    Tier,
    Tool,
    UnitDetail,
    UnitPage,
)
from app.workflows.scans.task import run_scan
from app.workflows.scans.terms import display_sarif, display_terms

router = APIRouter(tags=["scans"])
NOT_FOUND: dict[int | str, dict[str, Any]] = {
    404: {"model": ErrorResponse, "description": "Not found"}
}


def _accepted(scan: Scan) -> ScanAccepted:
    return ScanAccepted.model_validate(
        {"scan_id": scan.id, "snapshot_id": scan.snapshot_id, "status": scan.status}
    )


@router.post(
    "/projects/{project_id}/scans",
    response_model=ScanAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    responses={
        **NOT_FOUND,
        409: {"model": ErrorResponse, "description": "The source snapshot is not ready"},
        503: {"model": ErrorResponse, "description": "The scan queue is unavailable"},
    },
)
def create_scan(project: ProjectDep, payload: ScanCreate, session: SessionDep) -> ScanAccepted:
    """Queue a scan of a named npm package version or GitHub commit (the server builds the URL),
    or of a snapshot the project already holds (an uploaded archive, or a source scanned before).

    When the queue (Redis) cannot be reached the scan is recorded as failed with the reason and
    the answer is 503: no scan is left queued without a message.
    """
    settings = get_settings()
    scan = service.create_scan(session, project, payload, bucket=settings.s3_bucket)
    enqueue(session, scan, run_scan.delay, timeout=settings.scan_enqueue_timeout_seconds)
    return _accepted(scan)


@router.get("/scans/{scan_id}", response_model=ScanRead, responses=NOT_FOUND)
def get_scan(scan: ScanDep, session: SessionDep) -> ScanRead:
    """Status with timestamps, tool runs and the number of units per priority.

    A partial tool run names the files its stored SARIF says it did not analyse.
    """
    return ScanRead.model_validate(
        service.describe_scan(session, scan, read_object=_stored_object), from_attributes=True
    )


def _stored_object(key: str) -> bytes:
    """A stored artifact; the store is reached only for a partial run's SARIF."""
    return compare.object_reader(get_settings().s3_bucket)(key)


@router.post(
    "/scans/{scan_id}/cancel",
    response_model=ScanRead,
    responses={
        **NOT_FOUND,
        409: {"model": ErrorResponse, "description": "The scan has already finished"},
    },
)
def cancel_scan(scan: ScanDep, session: SessionDep) -> ScanRead:
    """Cancel a queued or running scan. Nothing it computes afterwards is stored."""
    service.cancel_scan(session, scan, now=datetime.now(UTC))
    return ScanRead.model_validate(service.describe_scan(session, scan), from_attributes=True)


@router.post(
    "/scans/{scan_id}/retry",
    response_model=ScanAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    responses={
        **NOT_FOUND,
        409: {"model": ErrorResponse, "description": "The scan cannot be started again"},
        503: {"model": ErrorResponse, "description": "The scan queue is unavailable"},
    },
)
def retry_scan(scan: ScanDep, session: SessionDep) -> ScanAccepted:
    """Start a failed, interrupted or cancelled scan again, as a new scan of the same snapshot.

    Repeating the request returns the same new scan: a scan is started again at most once.
    """
    retry, created = service.retry_scan(session, scan)
    if created:
        enqueue(session, retry, run_scan.delay, timeout=get_settings().scan_enqueue_timeout_seconds)
    return _accepted(retry)


@router.get("/scans/{scan_id}/units", response_model=UnitPage, responses=NOT_FOUND)
def list_units(
    scan: ScanDep,
    session: SessionDep,
    page: PageParamsDep,
    tier: Tier | None = None,
    tool: Tool | None = None,
    disposition: Disposition | None = None,
    review_list: ReviewListName | None = None,
    family: FamilyName | None = None,
    order: ReviewOrder | None = None,
) -> UnitPage:
    """Location units in queue order (P1, P2, U, P3, P4, then unit_key), in evidence order, or in
    placement order.

    `disposition=review` is the main review list; `filtered` lists what evidence removed.
    `review_list=reference` selects the review units on the reference list, `review` the
    others (a unit of a scan written without lists included).
    `family` selects one analysis family (one CWE) of the scan. `order` defaults to the scan's
    `review_order`: `evidence` for multi-cwe-v0.14 (experimental), else `queue`. In evidence
    order each unit carries `review_order`, why it has its place; ties keep the queue order.
    `order=placement` (display order, additive) lists the review list first, then the reference
    list, then the units outside both, each by queue order; it never changes membership.
    """
    units = service.list_units(
        session,
        scan,
        page=page,
        tier=tier,
        tool=tool,
        disposition=disposition,
        review_list=review_list,
        family=family,
        order=order,
    )
    return UnitPage.from_result(
        PageResult(
            items=display_terms(list(units.items)),
            total=units.total,
            limit=units.limit,
            offset=units.offset,
        )
    )


@router.get("/scans/{scan_id}/units/{unit_id}", response_model=UnitDetail, responses=NOT_FOUND)
def get_unit(scan: ScanDep, unit_id: uuid.UUID, session: SessionDep) -> UnitDetail:
    """Evidence record, reason, policy provenance and the raw findings of one unit."""
    detail = service.get_unit(session, scan, unit_id)
    # Where each raw alert sits in /report.sarif, so a reviewer can open the exported result
    # that carries the alert's reason (path-traversal-v0.4, command-injection-v0.7).
    positions = report.sarif_positions(session, scan)
    for finding in detail["findings"]:
        position = positions.get(finding["id"])
        finding["sarif_run_index"] = position[0] if position else None
        finding["sarif_result_index"] = position[1] if position else None
    return UnitDetail.model_validate(display_terms(detail))


@router.get("/scans/{scan_id}/report", response_model=ScanReport, responses=NOT_FOUND)
def get_report(scan: ScanDep, session: SessionDep) -> ScanReport:
    """Before/after report: alerts per tool, merged candidates, what was filtered and why.

    `incomplete_tool_runs` names every tool run that did not complete and the files a partial
    run did not analyse.
    """
    built = report.build_report(session, scan)
    runs = service.scan_tool_runs(session, scan, read_object=_stored_object)
    built["incomplete_tool_runs"] = [run for run in runs if run["status"] != "completed"]
    return ScanReport.model_validate(display_terms(built), from_attributes=True)


@router.get(
    "/scans/{scan_id}/report.sarif",
    response_model=SarifLog,
    response_model_by_alias=True,
    responses=NOT_FOUND,
)
def get_sarif(scan: ScanDep, session: SessionDep) -> SarifLog:
    """Every original alert as SARIF 2.1.0; filtered candidates carry a suppression."""
    return SarifLog.model_validate(display_sarif(report.build_sarif(session, scan)))


@router.get(
    "/scans/{scan_id}/compare/{baseline_id}",
    response_model=ScanComparison,
    responses={
        **NOT_FOUND,
        409: {"model": ErrorResponse, "description": "Not finished, or not the same snapshot"},
    },
)
def compare_scans(scan: ScanDep, baseline_id: uuid.UUID, session: SessionDep) -> ScanComparison:
    """What this scan reports beyond `baseline_id`, a scan of the same snapshot in another mode.

    Per family and language: units unchanged, units that took new alerts into an item the
    baseline already had (merged), units only this scan has (new: the extra items to review),
    and what is missing when a step did not complete. Each alert points at its result in this
    scan's /report.sarif.
    """
    baseline = get_or_raise(session, Scan, baseline_id, ScanNotFound)
    reader = compare.object_reader(get_settings().s3_bucket)
    return ScanComparison.model_validate(
        display_terms(compare.compare_scans(session, scan, baseline, read_object=reader))
    )
