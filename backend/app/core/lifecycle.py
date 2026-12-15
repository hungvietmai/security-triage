"""Which stored records a default list or statistic shows (the `Lifecycle` mixin's two states).

A record is *active* when it and every record it belongs to (a scan's snapshot and project, a
snapshot's project) have neither `archived_at` nor `trashed_at`. Lists and counts show active
records by default; `include_archived=true` adds archived ones; trashed records appear only in the
trash list. Callers pass the models of the chain they have joined, outermost first:

    statement.where(shown(Project, SourceSnapshot, Scan, include_archived=False))

`app.workflows.data_lifecycle.visibility` names the chains used by the lists across scans.
"""

from typing import Annotated, Literal

from fastapi import Query
from sqlalchemy import ColumnElement, and_, true

from app.core.models import Lifecycle

State = Literal["active", "archived", "trashed"]

IncludeArchived = Annotated[
    bool,
    Query(
        description="Also list and count archived records (hidden by default); records in the "
        "trash are never included"
    ),
]


def shown(*models: type[Lifecycle], include_archived: bool = False) -> ColumnElement[bool]:
    """True for rows whose records in `models` are all active (or archived, when included)."""
    conditions: list[ColumnElement[bool]] = []
    for model in models:
        conditions.append(model.trashed_at.is_(None))
        if not include_archived:
            conditions.append(model.archived_at.is_(None))
    return and_(true(), *conditions)


def state_of(*records: Lifecycle | None) -> State:
    """The effective state of the innermost record given its chain (outermost first)."""
    chain = [record for record in records if record is not None]
    if any(record.trashed_at is not None for record in chain):
        return "trashed"
    if any(record.archived_at is not None for record in chain):
        return "archived"
    return "active"
