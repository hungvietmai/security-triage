"""API models of data management: states, protection, impact previews, actions and the trash."""

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.core.lifecycle import State
from app.core.pagination import Page
from app.core.schemas import BlankToNone, InputSchema

Protection = Literal["research", "user"]
# The three levels a user can archive, trash, restore or delete permanently. Alerts, units,
# findings and assessments are not among them: a verdict on an alert goes through the review
# sheet, never through deletion.
Kind = Literal["project", "snapshot", "scan"]
Action = Literal["archive", "unarchive", "trash", "restore", "purge"]
Outcome = Literal["done", "unchanged", "refused", "not_found"]
BlockerCode = Literal[
    "protected",
    "active_scans",
    "not_in_trash",
    "in_trash",
    "parent_in_trash",
    "confirmation",
]
MAX_ITEMS = 200


class Answer(BaseModel):
    """A response model: fields with a default are still always present in the answer."""

    model_config = ConfigDict(json_schema_serialization_defaults_required=True)


class LifecycleRead(Answer):
    """Where a record stands: its own state timestamps, its effective state and its protection."""

    state: State = Field(
        description="Effective state: `trashed` when it or a record it belongs to is in the "
        "trash, else `archived` when it or one of them is archived, else `active`"
    )
    archived_at: datetime | None = Field(description="When this record itself was archived")
    trashed_at: datetime | None = Field(description="When this record itself went to the trash")
    held_by: Literal["project", "snapshot"] | None = Field(
        description="The record that makes this one archived or trashed, when not itself"
    )
    protection: Protection | None = Field(
        description="The project's protection, which every snapshot and scan of it inherits"
    )
    protection_reason: str | None


class ItemRef(InputSchema):
    kind: Kind
    id: uuid.UUID


class ScansByStatus(Answer):
    queued: int = 0
    running: int = 0
    completed: int = 0
    partial: int = 0
    failed: int = 0
    interrupted: int = 0
    cancelled: int = 0


class ImpactCounts(Answer):
    """Everything an action affects; a record reached twice (a project and one of its scans) is
    counted once."""

    projects: int = 0
    snapshots: int = 0
    scans: int = 0
    scans_by_status: ScansByStatus = Field(default_factory=ScansByStatus)
    units: int = Field(default=0, description="Location units (alerts merged per location)")
    assessments: int = Field(default=0, description="Priority assessments of those units")
    dossiers: int = Field(default=0, description="Assessments that hold an evidence dossier")
    findings: int = Field(default=0, description="Raw alerts of the tools")
    tool_runs: int = 0
    reviews: int = Field(default=0, description="Reviewer verdicts of the review sheet")
    sarif_files: int = Field(default=0, description="Stored SARIF files of the tool runs")
    sarif_bytes: int = 0
    artifact_files: int = Field(
        default=0, description="Every stored file of the scans (SARIF, logs, JSON)"
    )
    artifact_bytes: int = 0
    archives: int = Field(default=0, description="Stored source archives of the snapshots")
    archive_bytes: int = 0
    shared_archives: int = Field(
        default=0,
        description="Archives another remaining snapshot also uses: they are kept",
    )
    unrecorded_files: int | None = Field(
        default=None,
        description="For `purge`: files under the scan folders that no row names (an attempt "
        "that failed or was interrupted before recording them); they are removed with the "
        "folders. Null when not counted: another action, too many scans to list, or the object "
        "store could not be read (such files may exist)",
    )
    unrecorded_bytes: int | None = None


class Blocker(Answer):
    code: BlockerCode
    message: str
    scan_ids: list[uuid.UUID] = Field(
        default_factory=list, description="For `active_scans`: the queued or running scans"
    )


class ItemImpact(Answer):
    kind: Kind
    id: uuid.UUID
    found: bool
    label: str | None = Field(description="Project name, snapshot source or scan label")
    project_id: uuid.UUID | None
    project_name: str | None
    lifecycle: LifecycleRead | None
    allowed: bool
    blockers: list[Blocker]
    counts: ImpactCounts


class Impact(Answer):
    """What an action would do before it is done."""

    action: Action
    items: list[ItemImpact]
    totals: ImpactCounts = Field(description="Over the allowed items only")
    allowed: int
    refused: int
    confirmation_text: str | None = Field(
        description="For `purge`: the exact text the request must repeat in `confirmation`: for "
        "one record, its name (the project name, the snapshot source, the scan label); for a "
        "selection, `xóa vĩnh viễn N mục #xxxxxx`, whose digest names exactly the allowed records"
    )


class ActionRequest(InputSchema):
    action: Action
    items: list[ItemRef] = Field(min_length=1, max_length=MAX_ITEMS)
    confirmation: Annotated[str | None, Field(max_length=300), BlankToNone] = Field(
        default=None,
        description="For `purge`: the impact preview's `confirmation_text`, typed by the user",
    )


class SingleActionRequest(InputSchema):
    confirmation: Annotated[str | None, Field(max_length=300), BlankToNone] = Field(
        default=None,
        description="For `purge`: the impact preview's `confirmation_text`, typed by the user",
    )


class ImpactRequest(InputSchema):
    action: Action
    items: list[ItemRef] = Field(min_length=1, max_length=MAX_ITEMS)


class ItemResult(Answer):
    kind: Kind
    id: uuid.UUID
    label: str | None
    outcome: Outcome
    detail: str | None
    blockers: list[Blocker]


class ActionResult(Answer):
    action: Action
    results: list[ItemResult]
    done: int
    refused: int
    pending_storage_deletions: int = Field(
        default=0,
        description="After `purge`: recorded removals of stored objects (an object, or a scan's "
        "folder) not done yet: they failed, or the request left them to the API's background "
        "drainer to answer in time; both are retried",
    )
    scheduled_storage_deletions: int = Field(
        default=0,
        description="After `purge`: second sweeps of the folders of scans a worker held recently, "
        "due later (`STORAGE_RESWEEP_SECONDS`)",
    )


class TrashItem(Answer):
    kind: Kind
    id: uuid.UUID
    label: str
    project_id: uuid.UUID
    project_name: str
    trashed_at: datetime
    inside_trash: bool = Field(
        description="Its project (or snapshot) is in the trash too: restore that first"
    )
    snapshots: int = Field(description="Snapshots it holds (a project), else 0")
    scans: int = Field(description="Scans it holds (a project or snapshot), else 1")


class TrashPage(Page[TrashItem]):
    """Records in the trash, most recently trashed first."""


class ProtectionUpdate(InputSchema):
    protection: Literal["user"] | None = Field(
        description="`user` to protect the project, null to remove a user protection; the "
        "research protection cannot be set or removed through the API (an operator sets it "
        "with `python -m scripts.protect_project`)"
    )
    reason: Annotated[str | None, Field(max_length=500), BlankToNone] = None
    confirm_removal: bool = Field(
        default=False,
        description="Must be true to remove a user protection (409 otherwise): afterwards the "
        "project and everything in it can be trashed and deleted",
    )
