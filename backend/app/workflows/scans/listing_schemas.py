"""API models of the lists across scans: scans, snapshots, the overview and units of many scans."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.core.pagination import Page
from app.workflows.data_lifecycle.schemas import LifecycleRead
from app.workflows.scans.schemas import ScanStatus, UnitSummary

Verdict = Literal["confirmed", "false_positive", "uncertain"]
VerdictFilter = Literal["confirmed", "false_positive", "uncertain", "unreviewed"]
# The list a unit sits on, as counted on the scan page: the main review list, the reference
# list, filtered on evidence, or outside the declared review scope.
UnitBucket = Literal["review", "reference", "filtered", "out_of_scope"]
Scope = Literal["latest", "all"]
SCOPE_DESCRIPTION = (
    "`latest` (default): only the newest scan with a result (completed or partial) of each "
    "(source snapshot, profile), so repeated scans of the same snapshot under one profile are "
    "never added up; `all`: every scan with a result, repeated scans included (cumulative)"
)
PROFILE_DESCRIPTION = (
    "Count only the scans of this profile (analysis configuration), e.g. `minimal-v0.3`. "
    "Repeat it to count a set of profiles (`profile=minimal-v0.3&profile=minimal-v0.2`); a "
    "repeated name counts once. Omitted: every profile, scans that recorded none included. "
    "Profiles are always counted on their own and never merged: a location scanned under two "
    "profiles is counted once per profile. Any profile that is neither registered nor used by "
    "a stored scan answers 404"
)
# More names than this are not a set of configurations a page would ask for.
PROFILES_MAX = 20


class UnitCounts(BaseModel):
    """Units of a scan's result by list, counted as on the scan page."""

    units: int
    review: int = Field(description="Units on the main review list")
    reference: int = Field(description="Review units on the reference list")
    filtered: int = Field(description="Units filtered on evidence (kept on file)")
    out_of_scope: int = Field(description="Units outside the declared review scope")


class VerdictCounts(BaseModel):
    """Current verdicts of a reviewer on a scan's units; never part of any analysis count."""

    reviewed: int = Field(description="Units with a current verdict")
    reviewed_on_review_list: int = Field(
        description="Units of the main review list with a current verdict"
    )
    confirmed: int
    false_positive: int
    uncertain: int


class SnapshotSummary(BaseModel):
    id: uuid.UUID
    status: str
    source_kind: str | None
    source_coordinate: str | None
    upload_name: str | None
    sha256: str | None


class ScanListItem(BaseModel):
    """One scan in a list. Counts are present only for a scan that holds a result."""

    id: uuid.UUID
    project_id: uuid.UUID
    project_name: str
    status: ScanStatus
    profile: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    error_message: str | None
    retry_of: uuid.UUID | None
    snapshot: SnapshotSummary
    counts: UnitCounts | None = Field(
        description="None for a scan without a result (queued, running, failed, interrupted, "
        "cancelled)"
    )
    verdicts: VerdictCounts | None = Field(description="None for a scan without a result")
    lifecycle: LifecycleRead


class ScanListPage(Page[ScanListItem]):
    """One page of scans, newest first unless sorted otherwise."""


class LatestScanRead(BaseModel):
    id: uuid.UUID
    status: ScanStatus
    profile: str | None
    created_at: datetime


class SnapshotListItem(BaseModel):
    """A source snapshot of a project: what was scanned, and how often."""

    id: uuid.UUID
    project_id: uuid.UUID
    status: str
    source_kind: str | None = Field(
        description="npm_tarball, github_tarball or upload (a ZIP file or folder a user uploaded)"
    )
    source_coordinate: str | None
    upload_name: str | None
    sha256: str | None
    size_bytes: int | None
    file_count: int | None
    provenance_kind: str | None
    error_message: str | None
    created_at: datetime
    scan_count: int
    latest_scan: LatestScanRead | None
    lifecycle: LifecycleRead


class SnapshotPage(Page[SnapshotListItem]):
    """One page of a project's source snapshots, newest first."""


class SnapshotUploaded(BaseModel):
    snapshot: SnapshotListItem
    created: bool = Field(
        description="False when the project already had a snapshot with exactly these bytes; "
        "that snapshot is returned"
    )
    skipped_symlinks: int = Field(
        default=0, description="Symbolic links in the archive, never extracted or followed"
    )
    skipped_metadata: int = Field(
        default=0,
        description="macOS metadata entries (__MACOSX/, ._*, .DS_Store) left out of the snapshot",
    )


class ScanStatusCounts(BaseModel):
    total: int
    queued: int
    running: int
    completed: int
    partial: int
    failed: int
    interrupted: int
    cancelled: int


class ProfileTotals(BaseModel):
    """The scans and counted results of one profile (analysis configuration)."""

    profile: str | None = Field(description="The profile; null for scans that recorded none")
    scans: ScanStatusCounts = Field(
        description="Scans of this profile by state, with or without a result"
    )
    result_scans: int = Field(description="Scans of this profile whose results are counted")
    snapshots_with_result: int = Field(
        description="Source snapshots with a counted result under this profile"
    )
    units: UnitCounts = Field(description="Units of the counted results of this profile")
    verdicts: VerdictCounts


class Overview(BaseModel):
    """Counts of the whole system, or of one project with `project_id`.

    A project, a source snapshot, a scan and a unit are different things: `snapshots` counts stored
    snapshots whatever scanned them, `scans` counts runs, `result_scans` the runs whose results are
    counted, and `units` the location units of those results.
    """

    projects: int
    snapshots: int = Field(
        description="Every stored source snapshot (of the project), whatever profile scanned it"
    )
    profile: str | None = Field(
        description="The one profile the counts below are limited to; null when they are not "
        "limited to exactly one (read `profiles`)"
    )
    profiles: list[str] | None = Field(
        description="The profiles the counts below are limited to, sorted, each named once; "
        "null: every profile, scans that recorded none included"
    )
    scans: ScanStatusCounts = Field(
        description="Scans of the selected profiles (or of every one), by state"
    )
    scope: Scope = Field(description=SCOPE_DESCRIPTION)
    result_scans: int = Field(description="Scans whose results the unit counts below include")
    snapshots_with_result: int = Field(
        description="Distinct source snapshots with at least one counted result; a snapshot "
        "scanned under two profiles is one snapshot here"
    )
    spans_profiles: bool = Field(
        description="True when `units` and `verdicts` add up the results of more than one "
        "profile: the same location is then counted once per profile, so the totals are not a "
        "number of distinct locations (read `by_profile` instead)"
    )
    units: UnitCounts
    verdicts: VerdictCounts
    by_profile: list[ProfileTotals] = Field(
        description="The same counts for each profile that has a scan (in the project), whatever "
        "`profile` selects; sorted by profile name, scans without a profile last"
    )


class ScanContext(BaseModel):
    """The scan a unit of a cross-scan list belongs to."""

    id: uuid.UUID
    status: ScanStatus
    profile: str | None
    created_at: datetime
    project_id: uuid.UUID
    project_name: str
    snapshot: SnapshotSummary


class CurrentVerdict(BaseModel):
    verdict: Verdict
    note: str | None
    reviewer: str | None
    created_at: datetime


class AggregateUnit(UnitSummary):
    """A unit of one scan's result, listed across scans."""

    scan: ScanContext
    current_verdict: CurrentVerdict | None = Field(
        description="The reviewer's current verdict on the unit, if any"
    )


class AggregateUnitPage(Page[AggregateUnit]):
    """Units of many scans: review list first, then reference, then the others; each by tier."""
