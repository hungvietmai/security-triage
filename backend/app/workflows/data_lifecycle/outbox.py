"""Remove the stored objects that permanent deletions recorded (`StorageDeletion`).

`drain` handles one recorded removal per transaction: it locks the row (other drainers skip it),
removes the object or every object under the prefix, and deletes the row; a failure keeps the
row with the error and one more attempt, for the next round. Removing a missing object succeeds,
so a removal that was done but not recorded as done is harmless to repeat.

Before removing, the object is checked again against the rows that may name it: a snapshot
archive or manifest, a tool run's SARIF or log, or (for a scan's folder) the scan itself. One that
is named again is left in place and its record dropped.

A removal with `not_before` in the future (the second sweep of a deleted scan's folder, see
`service.purge_rows`) is not due yet: `drain` leaves it for a later round and `due`/`scheduled`
tell the two apart.

Drained right after the deletion's commit (the request, for a few seconds only: `deadline`), every
`STORAGE_DRAIN_INTERVAL_SECONDS` by the API (`start_drainer`), and on demand by
`python -m scripts.check_integrity --retry-pending`. A removal that runs into the deadline keeps its
row (removing an object twice is harmless) and goes on in the next round; it is not a failure.
"""

import logging
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import ColumnElement, or_, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.features.scans.models import Scan, ToolRun
from app.features.sources.models import SourceSnapshot
from app.features.storage.models import StorageDeletion
from app.workflows.scans.lifecycle import Reconciler

if TYPE_CHECKING:
    from types_boto3_s3.client import S3Client

logger = logging.getLogger(__name__)

SessionFactory = Callable[[], Session]
_LIST_PAGE = 1000


@dataclass
class Drained:
    removed_objects: int = 0
    done: list[uuid.UUID] = field(default_factory=list)
    failed: list[uuid.UUID] = field(default_factory=list)
    kept: list[uuid.UUID] = field(default_factory=list)
    # Started, or not started, before the deadline: left for the next round.
    unfinished: list[uuid.UUID] = field(default_factory=list)


def still_named(session: Session, deletion: StorageDeletion) -> bool:
    """Whether a remaining row names the object (or, for a scan folder, the scan exists)."""
    if deletion.kind == "prefix":
        name = deletion.key.removeprefix("scans/").rstrip("/")
        try:
            scan_id = uuid.UUID(name)
        except ValueError:
            return False
        return session.get(Scan, scan_id) is not None
    snapshot = session.scalar(
        select(SourceSnapshot.id).where(
            SourceSnapshot.bucket == deletion.bucket,
            or_(
                SourceSnapshot.object_key == deletion.key,
                SourceSnapshot.manifest_key == deletion.key,
            ),
        )
    )
    run = session.scalar(
        select(ToolRun.id).where(
            or_(ToolRun.result_key == deletion.key, ToolRun.log_key == deletion.key)
        )
    )
    return snapshot is not None or run is not None


def _past(deadline: float | None) -> bool:
    return deadline is not None and time.monotonic() >= deadline


def remove(
    storage: "S3Client", deletion: StorageDeletion, *, deadline: float | None = None
) -> tuple[int, bool]:
    """Remove the object, or every object under the prefix: the number removed (or asked), and
    whether it is done. A prefix stops between pages once `deadline` (monotonic) has passed."""
    if deletion.kind == "object":
        storage.delete_object(Bucket=deletion.bucket, Key=deletion.key)
        return 1, True
    removed = 0
    while True:
        listed = storage.list_objects_v2(
            Bucket=deletion.bucket, Prefix=deletion.key, MaxKeys=_LIST_PAGE
        )
        keys = [item["Key"] for item in listed.get("Contents", []) if "Key" in item]
        if not keys:
            return removed, True
        for key in keys:
            storage.delete_object(Bucket=deletion.bucket, Key=key)
        removed += len(keys)
        if not listed.get("IsTruncated"):
            return removed, True
        if _past(deadline):
            return removed, False


def due(now: datetime) -> ColumnElement[bool]:
    """Removals to carry out at `now`; the others wait for their `not_before`."""
    return or_(StorageDeletion.not_before.is_(None), StorageDeletion.not_before <= now)


def scheduled(now: datetime) -> ColumnElement[bool]:
    return StorageDeletion.not_before > now


def _next(
    session: Session, ids: Sequence[uuid.UUID] | None, skip: set[uuid.UUID], now: datetime
) -> StorageDeletion | None:
    statement = (
        select(StorageDeletion)
        .where(due(now))
        .order_by(StorageDeletion.created_at, StorageDeletion.id)
    )
    if ids is not None:
        statement = statement.where(StorageDeletion.id.in_(ids))
    if skip:
        statement = statement.where(StorageDeletion.id.not_in(skip))
    return session.scalars(statement.limit(1).with_for_update(skip_locked=True)).first()


def drain(
    session_factory: SessionFactory,
    storage: "S3Client",
    *,
    ids: Sequence[uuid.UUID] | None = None,
    limit: int = 500,
    now: datetime | None = None,
    deadline: float | None = None,
) -> Drained:
    """Carry out the recorded removals that are due (all, or those in `ids`), each in its own
    transaction; none is started after `deadline` (a `time.monotonic()` value)."""
    now = now or datetime.now(UTC)
    result = Drained()
    seen: set[uuid.UUID] = set()
    for _ in range(limit):
        if _past(deadline):
            return result
        with session_factory() as session:
            deletion = _next(session, ids, seen, now)
            if deletion is None:
                return result
            seen.add(deletion.id)
            if still_named(session, deletion):
                logger.warning("Stored object %s is named again; it is kept", deletion.key)
                session.delete(deletion)
                session.commit()
                result.kept.append(deletion.id)
                continue
            try:
                removed, complete = remove(storage, deletion, deadline=deadline)
            except Exception as error:  # the store may be down: keep the record for later
                deletion.attempts += 1
                deletion.last_error = f"{type(error).__name__}: {error}"[:2000]
                session.commit()
                result.failed.append(deletion.id)
                logger.warning("Could not remove %s from the object store: %s", deletion.key, error)
                continue
            result.removed_objects += removed
            if not complete:
                session.rollback()
                result.unfinished.append(deletion.id)
                return result
            session.delete(deletion)
            session.commit()
            result.done.append(deletion.id)
    return result


def drain_now() -> Drained:
    """One round over every recorded removal, with the application's own database and store."""
    from app.core.database import SessionLocal
    from app.core.storage import get_s3_client

    return drain(SessionLocal, get_s3_client())


def start_drainer(settings: Settings) -> Reconciler | None:
    """The API's periodic retry of recorded removals; None when the interval is 0."""
    if settings.storage_drain_interval_seconds <= 0:
        return None
    return Reconciler(drain_now, settings.storage_drain_interval_seconds).start()


def pending(session: Session) -> list[dict[str, Any]]:
    return [
        {
            "id": row.id,
            "bucket": row.bucket,
            "key": row.key,
            "kind": row.kind,
            "origin": row.origin,
            "attempts": row.attempts,
            "last_error": row.last_error,
            "created_at": row.created_at,
            "not_before": row.not_before,
        }
        for row in session.scalars(
            select(StorageDeletion).order_by(StorageDeletion.created_at, StorageDeletion.id)
        )
    ]
