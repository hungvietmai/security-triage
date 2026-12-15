"""Lists across scans: scans, a project's snapshots, the overview and the units of many scans.

Reads only. Counts come from `aggregate`, which selects and buckets units exactly as a scan's own
page does, so every number here equals the sum of the corresponding scan pages.
"""

import uuid
from collections.abc import Collection, Iterable, Sequence
from typing import Any

from sqlalchemy import and_, case, exists, func, or_, select, true
from sqlalchemy.orm import Session

from app.core.filtering import escape_like
from app.core.lifecycle import shown
from app.core.pagination import PageParams, PageResult
from app.features.findings.models import Finding
from app.features.projects.models import Project
from app.features.scans.models import SCAN_STATUSES, Scan, ToolRun
from app.features.sources.models import SourceSnapshot
from app.features.triage.models import LocationUnit, UnitAssessment, UnitFinding
from app.workflows.data_lifecycle import visibility
from app.workflows.scans import aggregate, service
from app.workflows.scans.aggregate import RESULT_STATES, ScanRow, Scope
from app.workflows.scans.families import FAMILY_OF_PROFILE
from app.workflows.scans.schemas import FamilyName, Tier, Tool

# Queue order of tiers, as the scan page (`service._QUEUE_ORDER`).
_TIER_ORDER = case({"P1": 0, "P2": 1, "U": 2, "P3": 3, "P4": 4}, value=UnitAssessment.priority)
# Placement order (W5) across scans: review list, then reference list, then the others.
_PLACEMENT = case(
    (
        and_(
            UnitAssessment.disposition == "review",
            or_(UnitAssessment.review_list.is_(None), UnitAssessment.review_list == "review"),
        ),
        0,
    ),
    (and_(UnitAssessment.disposition == "review", UnitAssessment.review_list == "reference"), 1),
    else_=2,
)


def _snapshot_summaries(
    session: Session, snapshot_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, dict[str, Any]]:
    if not snapshot_ids:
        return {}
    rows = session.execute(
        select(
            SourceSnapshot.id,
            SourceSnapshot.status,
            SourceSnapshot.source_kind,
            SourceSnapshot.source_coordinate,
            SourceSnapshot.upload_name,
            SourceSnapshot.sha256,
        ).where(SourceSnapshot.id.in_(set(snapshot_ids)))
    ).all()
    return {row.id: row._asdict() for row in rows}


def _scan_items(session: Session, rows: Sequence[ScanRow]) -> list[dict[str, Any]]:
    snapshots = _snapshot_summaries(session, [row.snapshot_id for row in rows])
    counts = aggregate.unit_counts(session, rows)
    verdicts = aggregate.verdict_counts(session, rows)
    lifecycles = visibility.scan_lifecycles(session, [row.id for row in rows])
    return [
        {
            "id": row.id,
            "project_id": row.project_id,
            "project_name": row.project_name,
            "status": row.status,
            "profile": row.profile,
            "created_at": row.created_at,
            "started_at": row.started_at,
            "finished_at": row.finished_at,
            "error_message": row.error_message,
            "retry_of": row.retry_of,
            "snapshot": snapshots[row.snapshot_id],
            "counts": counts.get(row.id),
            "verdicts": verdicts.get(row.id),
            "lifecycle": lifecycles[row.id],
        }
        for row in rows
    ]


def list_scans(
    session: Session,
    *,
    page: PageParams,
    project_id: uuid.UUID | None = None,
    status: str | None = None,
    profile: str | None = None,
    search: str | None = None,
    descending: bool = True,
    include_archived: bool = False,
) -> PageResult[dict[str, Any]]:
    """Scans, newest first (`descending=False`: oldest first), with their result counts."""
    statement = aggregate.scan_rows_statement(
        include_archived=include_archived, project_scoped=project_id is not None
    )
    if project_id is not None:
        statement = statement.where(SourceSnapshot.project_id == project_id)
    if status is not None:
        statement = statement.where(Scan.status == status)
    if profile is not None:
        statement = statement.where(aggregate.PROFILE == profile)
    if search:
        pattern = f"%{escape_like(search.lower())}%"
        statement = statement.where(
            or_(
                func.lower(Project.name).like(pattern, escape="\\"),
                func.lower(func.coalesce(SourceSnapshot.source_coordinate, "")).like(
                    pattern, escape="\\"
                ),
                func.lower(func.coalesce(SourceSnapshot.upload_name, "")).like(
                    pattern, escape="\\"
                ),
                func.lower(aggregate.PROFILE).like(pattern, escape="\\"),
            )
        )
    total = session.scalar(select(func.count()).select_from(statement.order_by(None).subquery()))
    order = (Scan.created_at.desc(), Scan.id.desc()) if descending else (Scan.created_at, Scan.id)
    rows = aggregate.to_rows(
        session.execute(statement.order_by(*order).limit(page.limit).offset(page.offset)).all()
    )
    return PageResult(
        items=_scan_items(session, rows), total=total or 0, limit=page.limit, offset=page.offset
    )


def scan_profiles(
    session: Session, *, project_id: uuid.UUID | None = None, include_archived: bool = False
) -> list[str]:
    """The profiles that scans used, for a filter control."""
    statement = (
        select(aggregate.PROFILE)
        .join(SourceSnapshot, SourceSnapshot.id == Scan.snapshot_id)
        .join(Project, Project.id == SourceSnapshot.project_id)
        .where(
            visibility.scans_shown(
                include_archived=include_archived, project_scoped=project_id is not None
            )
        )
        .distinct()
    )
    if project_id is not None:
        statement = statement.where(SourceSnapshot.project_id == project_id)
    profiles: list[str | None] = list(session.scalars(statement))
    return sorted(profile for profile in profiles if profile)


def snapshot_item(
    snapshot: SourceSnapshot,
    *,
    scan_count: int,
    latest: dict[str, Any] | None,
    lifecycle: Any = None,
) -> dict[str, Any]:
    return {
        "id": snapshot.id,
        "project_id": snapshot.project_id,
        "status": snapshot.status,
        "source_kind": snapshot.source_kind,
        "source_coordinate": snapshot.source_coordinate,
        "upload_name": snapshot.upload_name,
        "sha256": snapshot.sha256,
        "size_bytes": snapshot.size_bytes,
        "file_count": snapshot.file_count,
        "provenance_kind": snapshot.provenance_kind,
        "error_message": snapshot.error_message,
        "created_at": snapshot.created_at,
        "scan_count": scan_count,
        "latest_scan": latest,
        "lifecycle": lifecycle,
    }


def snapshot_items(
    session: Session, snapshots: Sequence[SourceSnapshot], *, include_archived: bool = False
) -> list[dict[str, Any]]:
    ids = [snapshot.id for snapshot in snapshots]
    scans: dict[uuid.UUID, list[dict[str, Any]]] = {}
    lifecycles = visibility.snapshot_lifecycles(session, ids)
    if ids:
        for row in session.execute(
            select(Scan.id, Scan.snapshot_id, Scan.status, aggregate.PROFILE.label("profile"))
            .add_columns(Scan.created_at)
            .where(Scan.snapshot_id.in_(ids), shown(Scan, include_archived=include_archived))
            .order_by(Scan.created_at.desc(), Scan.id.desc())
        ):
            scans.setdefault(row.snapshot_id, []).append(
                {
                    "id": row.id,
                    "status": row.status,
                    "profile": row.profile,
                    "created_at": row.created_at,
                }
            )
    return [
        snapshot_item(
            snapshot,
            scan_count=len(scans.get(snapshot.id, [])),
            latest=next(iter(scans.get(snapshot.id, [])), None),
            lifecycle=lifecycles.get(snapshot.id),
        )
        for snapshot in snapshots
    ]


def list_snapshots(
    session: Session, project_id: uuid.UUID, *, page: PageParams, include_archived: bool = False
) -> PageResult[dict[str, Any]]:
    statement = select(SourceSnapshot).where(
        SourceSnapshot.project_id == project_id,
        visibility.snapshots_shown(include_archived=include_archived, project_scoped=True),
    )
    total = session.scalar(select(func.count()).select_from(statement.subquery()))
    snapshots = session.scalars(
        statement.order_by(SourceSnapshot.created_at.desc(), SourceSnapshot.id.desc())
        .limit(page.limit)
        .offset(page.offset)
    ).all()
    return PageResult(
        items=snapshot_items(session, snapshots, include_archived=include_archived),
        total=total or 0,
        limit=page.limit,
        offset=page.offset,
    )


def is_known_profile(
    session: Session,
    profile: str,
    *,
    registered: Iterable[str],
    project_id: uuid.UUID | None = None,
    include_archived: bool = False,
) -> bool:
    """A profile the application registers, or one that a shown stored scan ran (a scan in the
    trash, or an archived one without `include_archived`, does not make it known).

    With `project_id`, as `scan_profiles` lists them: a scan of that project, whatever the
    project's own state (the page of an archived project or one in the trash), and only one."""
    if profile in registered:
        return True
    shown = (
        select(Scan.id)
        .join(SourceSnapshot, SourceSnapshot.id == Scan.snapshot_id)
        .join(Project, Project.id == SourceSnapshot.project_id)
        .where(
            aggregate.PROFILE == profile,
            visibility.scans_shown(
                include_archived=include_archived, project_scoped=project_id is not None
            ),
        )
    )
    if project_id is not None:
        shown = shown.where(SourceSnapshot.project_id == project_id)
    return bool(session.scalar(select(exists(shown))))


def _scan_states(
    session: Session, project_id: uuid.UUID | None, *, include_archived: bool = False
) -> dict[str | None, dict[str, int]]:
    """Scans shown (data_lifecycle.visibility) by profile and state. Grouped over a subquery, not
    on the JSON `PROFILE` expression: PostgreSQL may refuse a `GROUP BY` on an expression whose
    key is a bound parameter (avoided here, not verified on PostgreSQL)."""
    scans = (
        select(aggregate.PROFILE.label("profile"), Scan.status.label("status"))
        .join(SourceSnapshot, SourceSnapshot.id == Scan.snapshot_id)
        .join(Project, Project.id == SourceSnapshot.project_id)
        .where(
            visibility.scans_shown(
                include_archived=include_archived, project_scoped=project_id is not None
            )
        )
    )
    if project_id is not None:
        scans = scans.where(SourceSnapshot.project_id == project_id)
    rows = scans.subquery()
    states: dict[str | None, dict[str, int]] = {}
    for profile, status, count in session.execute(
        select(rows.c.profile, rows.c.status, func.count()).group_by(rows.c.profile, rows.c.status)
    ):
        states.setdefault(profile, dict.fromkeys(SCAN_STATUSES, 0))[status] = count
    return states


def _totals(
    states: Iterable[dict[str, int]],
    rows: Sequence[ScanRow],
    counts: dict[uuid.UUID, dict[str, int]],
    verdicts: dict[uuid.UUID, dict[str, int]],
) -> dict[str, Any]:
    """Scans by state and the counted results of `rows`, each scan's units counted once."""
    by_state = aggregate.total(states, dict.fromkeys(SCAN_STATUSES, 0))
    return {
        "scans": {"total": sum(by_state.values()), **by_state},
        "result_scans": len(rows),
        "snapshots_with_result": len({row.snapshot_id for row in rows}),
        "units": aggregate.total((counts[row.id] for row in rows), aggregate.empty_counts()),
        "verdicts": aggregate.total((verdicts[row.id] for row in rows), aggregate.empty_verdicts()),
    }


def overview(
    session: Session,
    *,
    scope: Scope = "latest",
    project_id: uuid.UUID | None = None,
    profiles: Collection[str] | None = None,
    include_archived: bool = False,
) -> dict[str, Any]:
    """Counts of projects, snapshots and scans, and of the units of the counted results, for a
    set of profiles or every profile (None), with the same counts for each profile apart
    (`by_profile`, always complete).

    Results of different profiles are never merged: `by_profile` is computed per profile from the
    same scans, so each entry equals the overview filtered to that profile, and the counts of a
    set are the sums of its entries (except `snapshots_with_result`, which counts each snapshot
    once). Archived records (unless `include_archived`) and records in the trash are left out of
    every count.
    """
    scoped = project_id is not None
    projects = (
        select(func.count())
        .select_from(Project)
        .where(true() if scoped else visibility.projects_shown(include_archived=include_archived))
    )
    snapshots = (
        select(func.count())
        .select_from(SourceSnapshot)
        .join(Project, Project.id == SourceSnapshot.project_id)
        .where(visibility.snapshots_shown(include_archived=include_archived, project_scoped=scoped))
    )
    if project_id is not None:
        projects = projects.where(Project.id == project_id)
        snapshots = snapshots.where(SourceSnapshot.project_id == project_id)
    states = _scan_states(session, project_id, include_archived=include_archived)
    results = aggregate.result_scans(
        session, scope=scope, project_id=project_id, include_archived=include_archived
    )
    counts = aggregate.unit_counts(session, results)
    verdicts = aggregate.verdict_counts(session, results)
    by_profile = [
        {"profile": name}
        | _totals(
            [states.get(name, {})],
            [row for row in results if row.profile == name],
            counts,
            verdicts,
        )
        for name in sorted(
            set(states) | {row.profile for row in results},
            key=lambda name: (name is None, name or ""),
        )
    ]
    # A name given twice still counts once; None (never an empty set) means every profile.
    names = None if profiles is None else sorted(set(profiles))
    if names is None:
        rows, selected = results, _totals(states.values(), results, counts, verdicts)
    else:
        rows = [row for row in results if row.profile in names]
        selected = _totals([states.get(name, {}) for name in names], rows, counts, verdicts)
    return {
        "projects": session.scalar(projects) or 0,
        "snapshots": session.scalar(snapshots) or 0,
        "profile": names[0] if names is not None and len(names) == 1 else None,
        "profiles": names,
        "scope": scope,
        "spans_profiles": len({row.profile for row in rows}) > 1,
        **selected,
        "by_profile": by_profile,
    }


def list_units(
    session: Session,
    *,
    page: PageParams,
    scope: Scope = "latest",
    project_id: uuid.UUID | None = None,
    profiles: Collection[str] | None = None,
    bucket: str | None = None,
    family: FamilyName | None = None,
    tier: Tier | None = None,
    tool: Tool | None = None,
    verdict: str | None = None,
    search: str | None = None,
    include_archived: bool = False,
) -> PageResult[dict[str, Any]]:
    """Units of the counted results: review list first, then reference, then the others; each
    by tier, then newest scan, then unit key. Every unit is one unit of one scan's own page; a
    location scanned under two of the profiles (`profiles`, None: every one) is listed once per
    profile. Records hidden by their state are left out."""
    scans = aggregate.result_scans(
        session,
        scope=scope,
        project_id=project_id,
        profiles=profiles,
        include_archived=include_archived,
    )
    by_id = {scan.id: scan for scan in scans}
    current = aggregate.latest_reviews([scan.id for scan in scans] if scans else [])
    statement = (
        select(LocationUnit.id, LocationUnit.scan_id)
        .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
        .join(Scan, Scan.id == LocationUnit.scan_id)
        .outerjoin(
            current,
            and_(
                current.c.scan_id == LocationUnit.scan_id,
                current.c.unit_key == LocationUnit.unit_key,
            ),
        )
        .where(aggregate.results_condition(scans))
    )
    if bucket == "review":
        statement = statement.where(
            UnitAssessment.disposition == "review",
            or_(UnitAssessment.review_list.is_(None), UnitAssessment.review_list == "review"),
        )
    elif bucket == "reference":
        statement = statement.where(
            UnitAssessment.disposition == "review", UnitAssessment.review_list == "reference"
        )
    elif bucket is not None:
        statement = statement.where(UnitAssessment.disposition == bucket)
    if family is not None:
        # A composite scan's units name their family; a single-profile scan's follow its profile.
        single = [
            scan.id
            for scan in scans
            if not scan.composite and FAMILY_OF_PROFILE.get(scan.profile or "") == family
        ]
        statement = statement.where(
            or_(
                LocationUnit.analysis_family == family,
                and_(LocationUnit.analysis_family.is_(None), LocationUnit.scan_id.in_(single)),
            )
        )
    if tier is not None:
        statement = statement.where(UnitAssessment.priority == tier)
    if tool is not None:
        statement = statement.where(
            exists()
            .where(UnitFinding.unit_id == LocationUnit.id)
            .where(Finding.id == UnitFinding.finding_id)
            .where(ToolRun.id == Finding.tool_run_id)
            .where(or_(ToolRun.tool == tool, ToolRun.tool.like(f"{tool}-%")))
        )
    if verdict == "unreviewed":
        statement = statement.where(current.c.verdict.is_(None))
    elif verdict is not None:
        statement = statement.where(current.c.verdict == verdict)
    if search:
        pattern = f"%{escape_like(search.lower())}%"
        statement = statement.where(
            func.lower(func.coalesce(LocationUnit.path, "")).like(pattern, escape="\\")
        )
    total = session.scalar(select(func.count()).select_from(statement.subquery()))
    window = session.execute(
        statement.order_by(
            _PLACEMENT,
            _TIER_ORDER,
            Scan.created_at.desc(),
            LocationUnit.scan_id,
            LocationUnit.unit_key,
            LocationUnit.id,
        )
        .limit(page.limit)
        .offset(page.offset)
    ).all()
    return PageResult(
        items=_unit_items(session, [(row.id, by_id[row.scan_id]) for row in window]),
        total=total or 0,
        limit=page.limit,
        offset=page.offset,
    )


def _unit_items(
    session: Session, window: Sequence[tuple[uuid.UUID, ScanRow]]
) -> list[dict[str, Any]]:
    if not window:
        return []
    unit_ids = [unit_id for unit_id, _ in window]
    scan_ids = {row.id for _, row in window}
    units = {
        unit.id: unit
        for unit in session.scalars(select(LocationUnit).where(LocationUnit.id.in_(unit_ids)))
    }
    assessments = {
        row.unit_id: row
        for row in session.execute(
            select(
                UnitAssessment.unit_id,
                UnitAssessment.priority,
                UnitAssessment.decision_id,
                UnitAssessment.reason,
                UnitAssessment.evidence["tools"].label("tools"),
                UnitAssessment.disposition,
                UnitAssessment.evidence["adjudication"].label("adjudication"),
                UnitAssessment.review_list,
                UnitAssessment.evidence["review_list"].label("review_list_evidence"),
                UnitAssessment.policy_version,
            ).where(UnitAssessment.unit_id.in_(unit_ids))
        )
    }
    # The scan objects give each unit its family exactly as the scan page does.
    scans = {scan.id: scan for scan in session.scalars(select(Scan).where(Scan.id.in_(scan_ids)))}
    snapshots = _snapshot_summaries(session, [row.snapshot_id for _, row in window])
    current = aggregate.latest_reviews(list(scan_ids))
    verdicts = {
        (row.scan_id, row.unit_key): row
        for row in session.execute(
            select(current).where(
                current.c.unit_key.in_([units[unit_id].unit_key for unit_id in unit_ids])
            )
        )
    }
    items = []
    for unit_id, row in window:
        unit = units[unit_id]
        assessment = assessments[unit_id]
        verdict = verdicts.get((row.id, unit.unit_key))
        items.append(
            service._summary(
                scans[row.id],
                unit,
                priority=assessment.priority,
                decision_id=assessment.decision_id,
                reason=assessment.reason,
                tools=assessment.tools or [],
                disposition=assessment.disposition,
                adjudication=assessment.adjudication,
                review_list=service.review_list_record(
                    assessment.review_list, assessment.review_list_evidence
                ),
            )
            | {
                "scan": {
                    "id": row.id,
                    "status": row.status,
                    "profile": row.profile,
                    "created_at": row.created_at,
                    "project_id": row.project_id,
                    "project_name": row.project_name,
                    "snapshot": snapshots[row.snapshot_id],
                },
                "current_verdict": (
                    {
                        "verdict": verdict.verdict,
                        "note": verdict.note,
                        "reviewer": verdict.reviewer,
                        "created_at": verdict.created_at,
                    }
                    if verdict is not None
                    else None
                ),
            }
        )
    return items


__all__ = [
    "RESULT_STATES",
    "is_known_profile",
    "list_scans",
    "list_snapshots",
    "list_units",
    "overview",
]
