"""Read-only lists across scans: every scan, a project's scans and snapshots, the overview, and
the units of many scans. Kept apart from the scan endpoints; nothing here writes."""

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query
from pydantic import StringConstraints

from app.core.config import get_settings
from app.core.database import SessionDep, get_or_raise
from app.core.exceptions import ErrorResponse
from app.core.filtering import SearchQuery
from app.core.lifecycle import IncludeArchived
from app.core.pagination import PageParamsDep, PageResult
from app.features.projects.dependencies import ProjectDep
from app.features.projects.exceptions import ProjectNotFound
from app.features.projects.models import Project
from app.workflows.scans import listing_service
from app.workflows.scans.exceptions import ScanProfileNotFound
from app.workflows.scans.listing_schemas import (
    PROFILE_DESCRIPTION,
    PROFILES_MAX,
    SCOPE_DESCRIPTION,
    AggregateUnitPage,
    Overview,
    ScanListPage,
    Scope,
    SnapshotPage,
    UnitBucket,
    VerdictFilter,
)
from app.workflows.scans.schemas import FamilyName, ScanStatus, Tier, Tool
from app.workflows.scans.terms import display_terms

router = APIRouter(tags=["lists"])
NOT_FOUND: dict[int | str, dict[str, Any]] = {
    404: {"model": ErrorResponse, "description": "Not found"}
}
ScanSort = Annotated[
    Literal["-created_at", "created_at"],
    Query(description="`-created_at` (default): newest first; `created_at`: oldest first"),
]
ProfileFilter = Annotated[str | None, Query(max_length=80, description="Scans of this profile")]
ScopeQuery = Annotated[Scope, Query(description=SCOPE_DESCRIPTION)]
# Repeatable: one name keeps the single-profile form of the API, several name a set.
CountedProfiles = Annotated[
    list[Annotated[str, StringConstraints(max_length=80)]] | None,
    Query(max_length=PROFILES_MAX, description=PROFILE_DESCRIPTION),
]


def _project(session: SessionDep, project_id: uuid.UUID | None) -> uuid.UUID | None:
    """A project filter given as a query parameter must name a project (404 otherwise)."""
    if project_id is not None:
        get_or_raise(session, Project, project_id, ProjectNotFound)
    return project_id


def _profiles(
    session: SessionDep,
    profiles: list[str] | None,
    *,
    project_id: uuid.UUID | None = None,
    include_archived: bool = False,
) -> list[str] | None:
    """The profiles statistics are limited to, sorted and each named once; every one must be
    registered or used by a stored scan that is shown (not in the trash; archived only with
    `include_archived`), 404 otherwise; with `project_id`, a scan of that project as
    `/scan-profiles?project_id=` lists them. None: every profile."""
    if profiles is None:
        return None
    names = sorted(set(profiles))
    registered = get_settings().scan_profiles
    if not all(
        listing_service.is_known_profile(
            session,
            name,
            registered=registered,
            project_id=project_id,
            include_archived=include_archived,
        )
        for name in names
    ):
        raise ScanProfileNotFound()
    return names


@router.get("/scans", response_model=ScanListPage, responses=NOT_FOUND)
def list_scans(
    session: SessionDep,
    page: PageParamsDep,
    project_id: uuid.UUID | None = None,
    status: ScanStatus | None = None,
    profile: ProfileFilter = None,
    q: SearchQuery = None,
    sort: ScanSort = "-created_at",
    include_archived: IncludeArchived = False,
) -> ScanListPage:
    """Every scan, newest first, with its project, snapshot and, for a scan with a result, its
    units by list and its reviewer verdicts (counted as on the scan page).

    `q` matches the project name, the source coordinate, the uploaded name or the profile.
    """
    return ScanListPage.from_result(
        listing_service.list_scans(
            session,
            page=page,
            project_id=_project(session, project_id),
            status=status,
            profile=profile,
            search=q,
            descending=sort == "-created_at",
            include_archived=include_archived,
        )
    )


@router.get("/scan-profiles", response_model=list[str], responses=NOT_FOUND)
def list_scan_profiles(
    session: SessionDep,
    project_id: uuid.UUID | None = None,
    include_archived: IncludeArchived = False,
) -> list[str]:
    """The profiles stored scans used, sorted; for a filter control."""
    return listing_service.scan_profiles(
        session, project_id=_project(session, project_id), include_archived=include_archived
    )


@router.get("/projects/{project_id}/scans", response_model=ScanListPage, responses=NOT_FOUND)
def list_project_scans(
    project: ProjectDep,
    session: SessionDep,
    page: PageParamsDep,
    status: ScanStatus | None = None,
    profile: ProfileFilter = None,
    q: SearchQuery = None,
    sort: ScanSort = "-created_at",
    include_archived: IncludeArchived = False,
) -> ScanListPage:
    """The project's scans, newest first; as `GET /scans?project_id=`."""
    return ScanListPage.from_result(
        listing_service.list_scans(
            session,
            page=page,
            project_id=project.id,
            status=status,
            profile=profile,
            search=q,
            descending=sort == "-created_at",
            include_archived=include_archived,
        )
    )


@router.get("/projects/{project_id}/snapshots", response_model=SnapshotPage, responses=NOT_FOUND)
def list_project_snapshots(
    project: ProjectDep,
    session: SessionDep,
    page: PageParamsDep,
    include_archived: IncludeArchived = False,
) -> SnapshotPage:
    """The project's source snapshots (npm package versions, GitHub commits and uploads), newest
    first, each with its number of scans and its latest scan."""
    return SnapshotPage.from_result(
        listing_service.list_snapshots(
            session, project.id, page=page, include_archived=include_archived
        )
    )


@router.get("/overview", response_model=Overview, responses=NOT_FOUND)
def get_overview(
    session: SessionDep,
    scope: ScopeQuery = "latest",
    project_id: uuid.UUID | None = None,
    profile: CountedProfiles = None,
    include_archived: IncludeArchived = False,
) -> Overview:
    """Counts of projects, snapshots and scans by state, and the units of the counted results by
    list with the reviewer verdicts on them. `project_id` limits every count to one project,
    `profile` (repeatable) the scans and units to one profile or a set of profiles;
    `by_profile` always gives every profile apart."""
    scoped = _project(session, project_id)
    return Overview.model_validate(
        listing_service.overview(
            session,
            scope=scope,
            project_id=scoped,
            profiles=_profiles(
                session, profile, project_id=scoped, include_archived=include_archived
            ),
            include_archived=include_archived,
        )
    )


@router.get("/units", response_model=AggregateUnitPage, responses=NOT_FOUND)
def list_units(
    session: SessionDep,
    page: PageParamsDep,
    scope: ScopeQuery = "latest",
    project_id: uuid.UUID | None = None,
    profile: CountedProfiles = None,
    list_name: Annotated[
        UnitBucket | None,
        Query(alias="list", description="review, reference, filtered or out_of_scope"),
    ] = None,
    family: FamilyName | None = None,
    tier: Tier | None = None,
    tool: Tool | None = None,
    verdict: VerdictFilter | None = None,
    q: SearchQuery = None,
    include_archived: IncludeArchived = False,
) -> AggregateUnitPage:
    """Location units of many scans' results with their scan and current verdict: the review list
    first, then the reference list, then filtered and out-of-scope units; each by tier, newest
    scan first. `q` matches the file path; `profile` (repeatable) keeps the units of one profile
    or of a set of profiles, as `/overview` counts them (a location scanned under two of the
    profiles is listed once per profile). A unit's verdict is a reviewer's conclusion, never part
    of the analysis."""
    scoped = _project(session, project_id)
    units = listing_service.list_units(
        session,
        page=page,
        scope=scope,
        project_id=scoped,
        profiles=_profiles(session, profile, project_id=scoped, include_archived=include_archived),
        bucket=list_name,
        family=family,
        tier=tier,
        tool=tool,
        verdict=verdict,
        search=q,
        include_archived=include_archived,
    )
    return AggregateUnitPage.from_result(
        PageResult(
            items=display_terms(list(units.items)),
            total=units.total,
            limit=units.limit,
            offset=units.offset,
        )
    )
