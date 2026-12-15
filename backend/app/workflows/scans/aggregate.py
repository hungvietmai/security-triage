"""Results of many scans at once: which scans have a result, which one is the latest of its kind,
and the units of those results counted exactly as each scan's own page counts them.

A scan page selects its units with `service.result_filters(scan)` and counts a review unit on the
reference list as `reference` (`service._count_bucket`). Everything here applies the same two rules
to a set of scans in one query, so a list, the overview and the scan page always agree.

Only `completed` and `partial` scans hold a result; queued, running, failed, interrupted and
cancelled ones contribute nothing. Several scans of one snapshot under one profile analyse the same
code, so the "latest" scope keeps only the newest scan with a result of each (snapshot, profile):
summing all of them would count the same code more than once.
"""

import uuid
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from sqlalchemy import ColumnElement, Select, and_, false, func, or_, select
from sqlalchemy.orm import Session

from app.features.projects.models import Project
from app.features.reviews.models import UnitReview
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.features.triage.models import LocationUnit, UnitAssessment
from app.workflows.data_lifecycle import visibility
from app.workflows.scans.families import COMPOSITION_VERSION

RESULT_STATES = ("completed", "partial")
Scope = Literal["latest", "all"]
# The buckets a unit is counted in, as on the scan page (`service._count_bucket`).
BUCKETS = ("review", "reference", "filtered", "out_of_scope")
VERDICT_NAMES = ("confirmed", "false_positive", "uncertain")

# The profile a scan ran: the worker records `profile_id`, the request `profile`.
PROFILE = func.coalesce(Scan.config["profile_id"].as_string(), Scan.config["profile"].as_string())
# A composite scan records its composition; its units carry their own family's versions.
COMPOSITE = Scan.config["composition"].as_string().is_not(None)


@dataclass(frozen=True, slots=True)
class ScanRow:
    """The columns of a scan that lists and counts need, without its (large) config."""

    id: uuid.UUID
    snapshot_id: uuid.UUID
    project_id: uuid.UUID
    project_name: str
    status: str
    profile: str | None
    composite: bool
    reconciler_version: str | None
    policy_version: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    error_message: str | None
    retry_of: uuid.UUID | None

    @property
    def has_result(self) -> bool:
        return self.status in RESULT_STATES


def scan_rows_statement(
    *, include_archived: bool = False, project_scoped: bool = False, any_state: bool = False
) -> Select[Any]:
    """Every scan shown (`visibility.scans_shown`) with its project and profile; callers add
    filters and an order. `any_state`: no lifecycle filter, for a caller that already holds one
    scan and counts that scan itself, whatever its archive or trash state."""
    statement = (
        select(
            Scan.id,
            Scan.snapshot_id,
            SourceSnapshot.project_id,
            Project.name.label("project_name"),
            Scan.status,
            PROFILE.label("profile"),
            COMPOSITE.label("composite"),
            Scan.reconciler_version,
            Scan.policy_version,
            Scan.created_at,
            Scan.started_at,
            Scan.finished_at,
            Scan.error_message,
            Scan.retry_of,
        )
        .join(SourceSnapshot, SourceSnapshot.id == Scan.snapshot_id)
        .join(Project, Project.id == SourceSnapshot.project_id)
    )
    if any_state:
        return statement
    return statement.where(
        visibility.scans_shown(include_archived=include_archived, project_scoped=project_scoped)
    )


def to_rows(rows: Iterable[Any]) -> list[ScanRow]:
    return [
        ScanRow(
            id=row.id,
            snapshot_id=row.snapshot_id,
            project_id=row.project_id,
            project_name=row.project_name,
            status=row.status,
            profile=row.profile,
            composite=bool(row.composite),
            reconciler_version=row.reconciler_version,
            policy_version=row.policy_version,
            created_at=row.created_at,
            started_at=row.started_at,
            finished_at=row.finished_at,
            error_message=row.error_message,
            retry_of=row.retry_of,
        )
        for row in rows
    ]


def result_scans(
    session: Session,
    *,
    scope: Scope = "latest",
    project_id: uuid.UUID | None = None,
    profiles: Collection[str] | None = None,
    include_archived: bool = False,
) -> list[ScanRow]:
    """The scans whose results count: every scan with a result, or (`latest`) the newest scan
    with a result of each (snapshot, profile). `profiles` keeps those profiles' scans only (None:
    every profile); results of different profiles are never merged, whatever the filter. Scans
    hidden by their state (data_lifecycle.visibility) never count."""
    statement = scan_rows_statement(
        include_archived=include_archived, project_scoped=project_id is not None
    ).where(Scan.status.in_(RESULT_STATES))
    if project_id is not None:
        statement = statement.where(SourceSnapshot.project_id == project_id)
    if profiles is not None:
        statement = statement.where(PROFILE.in_(profiles))
    if scope == "latest":
        rank = (
            func.row_number()
            .over(
                partition_by=(Scan.snapshot_id, PROFILE),
                order_by=(Scan.created_at.desc(), Scan.id.desc()),
            )
            .label("rank")
        )
        ranked = statement.add_columns(rank).subquery()
        statement = select(*(ranked.c[name] for name in ranked.c.keys() if name != "rank")).where(
            ranked.c.rank == 1
        )
    return to_rows(session.execute(statement).all())


def results_condition(scans: Sequence[ScanRow]) -> ColumnElement[bool]:
    """The unit and assessment rows of the results of `scans`, each selected as
    `service.result_filters` selects it for that scan alone. Needs the assessment joined."""
    composite = [scan.id for scan in scans if scan.has_result and scan.composite]
    versions: dict[tuple[str | None, str | None], list[uuid.UUID]] = {}
    for scan in scans:
        if scan.has_result and not scan.composite:
            versions.setdefault((scan.reconciler_version, scan.policy_version), []).append(scan.id)
    conditions: list[ColumnElement[bool]] = []
    if composite:
        conditions.append(LocationUnit.scan_id.in_(composite))
    for (reconciler, policy), ids in versions.items():
        conditions.append(
            and_(
                LocationUnit.scan_id.in_(ids),
                LocationUnit.reconciler_version.in_((reconciler, COMPOSITION_VERSION)),
                UnitAssessment.policy_version.in_((policy, COMPOSITION_VERSION)),
            )
        )
    return or_(*conditions) if conditions else false()


def bucket_of(disposition: str, review_list: str | None) -> str:
    """The count a unit adds to; equal to `service._count_bucket`."""
    return "reference" if disposition == "review" and review_list == "reference" else disposition


def empty_counts() -> dict[str, int]:
    return {"units": 0} | dict.fromkeys(BUCKETS, 0)


def unit_counts(session: Session, scans: Sequence[ScanRow]) -> dict[uuid.UUID, dict[str, int]]:
    """Per scan with a result: its units by bucket, as its own page counts them."""
    counts = {scan.id: empty_counts() for scan in scans if scan.has_result}
    if not counts:
        return counts
    for scan_id, disposition, review_list, count in session.execute(
        select(
            LocationUnit.scan_id,
            UnitAssessment.disposition,
            UnitAssessment.review_list,
            func.count(),
        )
        .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
        .where(results_condition(scans))
        .group_by(LocationUnit.scan_id, UnitAssessment.disposition, UnitAssessment.review_list)
    ):
        entry = counts[scan_id]
        entry["units"] += count
        entry[bucket_of(disposition, review_list)] += count
    return counts


def latest_reviews(scan_ids: Sequence[uuid.UUID] | None = None) -> Any:
    """Subquery: the current (newest) verdict of each (scan, unit key)."""
    rank = (
        func.row_number()
        .over(
            partition_by=(UnitReview.scan_id, UnitReview.unit_key),
            order_by=(UnitReview.created_at.desc(), UnitReview.id.desc()),
        )
        .label("rank")
    )
    statement = select(
        UnitReview.id,
        UnitReview.scan_id,
        UnitReview.unit_key,
        UnitReview.verdict,
        UnitReview.note,
        UnitReview.reviewer,
        UnitReview.created_at,
        rank,
    )
    if scan_ids is not None:
        statement = statement.where(UnitReview.scan_id.in_(scan_ids))
    ranked = statement.subquery()
    return (
        select(
            ranked.c.id,
            ranked.c.scan_id,
            ranked.c.unit_key,
            ranked.c.verdict,
            ranked.c.note,
            ranked.c.reviewer,
            ranked.c.created_at,
        )
        .where(ranked.c.rank == 1)
        .subquery()
    )


def empty_verdicts() -> dict[str, int]:
    return {"reviewed": 0, "reviewed_on_review_list": 0} | dict.fromkeys(VERDICT_NAMES, 0)


def verdict_counts(session: Session, scans: Sequence[ScanRow]) -> dict[uuid.UUID, dict[str, int]]:
    """Per scan with a result: the current verdicts of its units (units of its result only)."""
    counts = {scan.id: empty_verdicts() for scan in scans if scan.has_result}
    if not counts:
        return counts
    current = latest_reviews(list(counts))
    for scan_id, verdict, disposition, review_list, count in session.execute(
        select(
            LocationUnit.scan_id,
            current.c.verdict,
            UnitAssessment.disposition,
            UnitAssessment.review_list,
            func.count(),
        )
        .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
        .join(
            current,
            and_(
                current.c.scan_id == LocationUnit.scan_id,
                current.c.unit_key == LocationUnit.unit_key,
            ),
        )
        .where(results_condition(scans))
        .group_by(
            LocationUnit.scan_id,
            current.c.verdict,
            UnitAssessment.disposition,
            UnitAssessment.review_list,
        )
    ):
        entry = counts[scan_id]
        entry[verdict] += count
        entry["reviewed"] += count
        if bucket_of(disposition, review_list) == "review":
            entry["reviewed_on_review_list"] += count
    return counts


def total(counts: Iterable[dict[str, int]], template: dict[str, int]) -> dict[str, int]:
    summed = dict(template)
    for entry in counts:
        for key, value in entry.items():
            summed[key] = summed.get(key, 0) + value
    return summed
