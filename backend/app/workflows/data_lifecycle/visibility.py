"""What the lists across scans and their statistics show: the one place they filter by state.

Archived records are hidden unless `include_archived`; records in the trash are always hidden
(the trash list is `service.trash_items`). A record is hidden when it or a record it belongs to is
hidden, so the conditions name the whole chain: project, snapshot, scan.

A list asked for one project (`project_id`) shows that project's contents whatever the project's
own state, so the page of an archived project, or of one in the trash, still shows what it holds;
the states of its snapshots and scans still apply.

Used by `app.workflows.scans.aggregate.scan_rows_statement` (every scan list and every unit
count), `listing_service.overview` (project, snapshot and scan counts), `listing_service`'s
snapshot list and profile list, and `lifecycles` gives each listed item its state.
"""

import uuid
from collections.abc import Sequence
from typing import Literal, cast

from sqlalchemy import ColumnElement, select
from sqlalchemy.orm import Session

from app.core.lifecycle import State, shown, state_of
from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.workflows.data_lifecycle.schemas import LifecycleRead

Holder = Literal["project", "snapshot"]


def scans_shown(
    *, include_archived: bool = False, project_scoped: bool = False
) -> ColumnElement[bool]:
    """Scans to list and count; needs Scan, SourceSnapshot and (unless scoped) Project joined."""
    chain = (SourceSnapshot, Scan) if project_scoped else (Project, SourceSnapshot, Scan)
    return shown(*chain, include_archived=include_archived)


def snapshots_shown(
    *, include_archived: bool = False, project_scoped: bool = False
) -> ColumnElement[bool]:
    """Snapshots to list and count; needs SourceSnapshot and (unless scoped) Project joined."""
    chain = (SourceSnapshot,) if project_scoped else (Project, SourceSnapshot)
    return shown(*chain, include_archived=include_archived)


def projects_shown(*, include_archived: bool = False) -> ColumnElement[bool]:
    return shown(Project, include_archived=include_archived)


def _record(
    state: State,
    own: Project | SourceSnapshot | Scan,
    project: Project,
    held_by: Holder | None,
) -> LifecycleRead:
    return LifecycleRead(
        state=state,
        archived_at=own.archived_at,
        trashed_at=own.trashed_at,
        held_by=held_by,
        protection=project.protection,  # type: ignore[arg-type]
        protection_reason=project.protection_reason,
    )


def _held_by(*chain: tuple[str, Project | SourceSnapshot | Scan]) -> Holder | None:
    """The outermost record that makes the innermost one trashed or archived, if not itself."""
    *outer, (_, own) = chain
    own_state = state_of(own)
    for kind, record in outer:
        mine = state_of(record)
        if mine == "trashed" or (mine == "archived" and own_state == "active"):
            return cast(Holder, kind)
    return None


def lifecycle_of(
    chain: Sequence[tuple[str, Project | SourceSnapshot | Scan]], project: Project
) -> LifecycleRead:
    """The record last in `chain` (outermost first): its effective state, own timestamps and the
    project's protection."""
    return _record(
        state_of(*(record for _, record in chain)), chain[-1][1], project, _held_by(*chain)
    )


def scan_lifecycles(
    session: Session, scan_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, LifecycleRead]:
    """Each scan's state (with its snapshot's and project's) and its project's protection."""
    if not scan_ids:
        return {}
    rows = session.execute(
        select(Scan, SourceSnapshot, Project)
        .join(SourceSnapshot, SourceSnapshot.id == Scan.snapshot_id)
        .join(Project, Project.id == SourceSnapshot.project_id)
        .where(Scan.id.in_(set(scan_ids)))
    ).all()
    return {
        scan.id: _record(
            state_of(project, snapshot, scan),
            scan,
            project,
            _held_by(("project", project), ("snapshot", snapshot), ("scan", scan)),
        )
        for scan, snapshot, project in rows
    }


def snapshot_lifecycles(
    session: Session, snapshot_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, LifecycleRead]:
    if not snapshot_ids:
        return {}
    rows = session.execute(
        select(SourceSnapshot, Project)
        .join(Project, Project.id == SourceSnapshot.project_id)
        .where(SourceSnapshot.id.in_(set(snapshot_ids)))
    ).all()
    return {
        snapshot.id: _record(
            state_of(project, snapshot),
            snapshot,
            project,
            _held_by(("project", project), ("snapshot", snapshot)),
        )
        for snapshot, project in rows
    }


def project_lifecycle(project: Project) -> LifecycleRead:
    return _record(state_of(project), project, project, None)
