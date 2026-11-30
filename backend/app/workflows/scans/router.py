import uuid
from typing import Any

from fastapi import APIRouter, status

from app.core.config import get_settings
from app.core.database import SessionDep, get_or_raise
from app.core.exceptions import ErrorResponse
from app.core.pagination import PageParamsDep
from app.features.projects.dependencies import ProjectDep
from app.features.scans.models import Scan
from app.workflows.scans import compare, report, service
from app.workflows.scans.dependencies import ScanDep
from app.workflows.scans.exceptions import ScanNotFound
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

router = APIRouter(tags=["scans"])
NOT_FOUND: dict[int | str, dict[str, Any]] = {
    404: {"model": ErrorResponse, "description": "Not found"}
}


@router.post(
    "/projects/{project_id}/scans",
    response_model=ScanAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    responses=NOT_FOUND,
)
def create_scan(project: ProjectDep, payload: ScanCreate, session: SessionDep) -> ScanAccepted:
    """Queue a scan of a named npm package version or GitHub commit; the server builds the URL."""
    scan = service.create_scan(session, project, payload, bucket=get_settings().s3_bucket)
    run_scan.delay(str(scan.id))
    return ScanAccepted(scan_id=scan.id, snapshot_id=scan.snapshot_id, status=scan.status)


@router.get("/scans/{scan_id}", response_model=ScanRead, responses=NOT_FOUND)
def get_scan(scan: ScanDep, session: SessionDep) -> ScanRead:
    """Status with timestamps, tool runs and the number of units per priority."""
    return ScanRead.model_validate(service.describe_scan(session, scan), from_attributes=True)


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
    """Location units in queue order (P1, P2, U, P3, P4, then unit_key) or in evidence order.

    `disposition=review` is the main review list; `filtered` lists what evidence removed.
    `review_list=reference` selects the review units on the reference list, `review` the
    others (a unit of a scan written without lists included).
    `family` selects one analysis family (one CWE) of the scan. `order` defaults to the scan's
    `review_order`: `evidence` for multi-cwe-v0.14 (experimental), else `queue`. In evidence
    order each unit carries `review_order`, why it has its place; ties keep the queue order.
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
    return UnitPage.from_result(units)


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
    return UnitDetail.model_validate(detail)


@router.get("/scans/{scan_id}/report", response_model=ScanReport, responses=NOT_FOUND)
def get_report(scan: ScanDep, session: SessionDep) -> ScanReport:
    """Before/after report: alerts per tool, merged candidates, what was filtered and why."""
    return ScanReport.model_validate(report.build_report(session, scan), from_attributes=True)


@router.get(
    "/scans/{scan_id}/report.sarif",
    response_model=SarifLog,
    response_model_by_alias=True,
    responses=NOT_FOUND,
)
def get_sarif(scan: ScanDep, session: SessionDep) -> SarifLog:
    """Every original alert as SARIF 2.1.0; filtered candidates carry a suppression."""
    return SarifLog.model_validate(report.build_sarif(session, scan))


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
        compare.compare_scans(session, scan, baseline, read_object=reader)
    )
