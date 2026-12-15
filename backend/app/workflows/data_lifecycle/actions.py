"""One request of data management: the impact preview, or an action over one or more records.

Every action reads and locks its records, decides per record (`service.assess`), changes the
allowed ones and commits once. Records that are refused are reported with their reasons and left
as they were; a bulk request therefore does what it can and says what it could not. A permanent
deletion is refused as a whole when the confirmation does not repeat the preview's text for the
records it would delete: per record (`confirmation` blocker) for a request about one record, with
409 (`PurgeScopeChanged`) for a selection, whose text names the set it was shown.
"""

import logging
import re
import time
import uuid
from collections.abc import Sequence
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.storage import get_s3_client
from app.core.worker_registry import redis_client
from app.features.storage.models import StorageDeletion
from app.workflows.data_lifecycle import outbox, queue, service
from app.workflows.data_lifecycle.exceptions import PurgeScopeChanged
from app.workflows.data_lifecycle.schemas import (
    Action,
    ActionResult,
    Blocker,
    Impact,
    ImpactCounts,
    ItemImpact,
    ItemRef,
    ItemResult,
)

if TYPE_CHECKING:
    from redis import Redis
    from types_boto3_s3.client import S3Client

logger = logging.getLogger(__name__)

# The request removes stored objects for this long at most after the commit, so a large deletion
# answers in time (Nginx waits 300 s on /api/v1/data/); the API's drainer does the rest.
PURGE_DRAIN_SECONDS = 10.0
# The preview lists at most this many scan folders to count the files no row names.
UNRECORDED_SCAN_LIMIT = 200
# A selection's confirmation as the preview gives it (service.confirmation_text).
SELECTION_TEXT = re.compile(r"xóa vĩnh viễn \d+ mục #[0-9a-f]{6}")


def _unique(refs: Sequence[ItemRef]) -> list[ItemRef]:
    seen: set[tuple[str, uuid.UUID]] = set()
    unique = []
    for ref in refs:
        if (ref.kind, ref.id) not in seen:
            seen.add((ref.kind, ref.id))
            unique.append(ref)
    return unique


def preview(session: Session, action: Action, refs: Sequence[ItemRef]) -> Impact:
    """What `action` would do to each record and in total; changes nothing. For `purge` it also
    counts the files under the scan folders that no row names (attempts that failed or were
    interrupted before recording them): they go with the folders."""
    bucket = get_settings().s3_bucket
    targets = service.load_targets(session, _unique(refs), lock=False)
    _assess_all(session, targets, action)
    unrecorded = (
        service.UnrecordedFiles(session, storage_client, bucket=bucket, limit=UNRECORDED_SCAN_LIMIT)
        if action == "purge"
        else None
    )
    items = []
    for target in targets:
        items.append(
            ItemImpact(
                kind=target.ref.kind,
                id=target.ref.id,
                found=target.found,
                label=target.label,
                project_id=target.project.id if target.project else None,
                project_name=target.project.name if target.project else None,
                lifecycle=target.lifecycle(),
                allowed=target.found and not target.blockers,
                blockers=target.blockers,
                counts=service.target_counts(session, target, bucket, unrecorded=unrecorded)
                if target.found
                else ImpactCounts(),
            )
        )
    allowed = sum(1 for item in items if item.allowed)
    return Impact(
        action=action,
        items=items,
        totals=service.totals(session, targets, bucket, unrecorded=unrecorded)
        if allowed
        else ImpactCounts(),
        allowed=allowed,
        refused=len(items) - allowed,
        confirmation_text=service.confirmation_text(targets) if action == "purge" else None,
    )


def _assess_all(session: Session, targets: Sequence[service.Target], action: Action) -> None:
    """Assess every target, holders first. A restore counts what the same request restores
    before: a scan restored with its project is not refused for the project being in the trash.
    A record put in the trash with its holder is noted as going with it."""
    restored: set[uuid.UUID] = set()
    for index in service.holders_first(targets):
        target = targets[index]
        service.assess(session, target, action, restored=restored)
        if action == "restore" and target.found and not target.blockers:
            if target.unchanged:
                holder = target.holder_among({(t.ref.kind, t.ref.id) for t in targets})
                if holder is not None and target.parent_trashed() == holder:
                    target.note = service.with_holder_note(action, holder)
            restored.add(target.ref.id)
    if action == "trash":
        going = {
            (t.ref.kind, t.ref.id)
            for t in targets
            if t.found and not t.blockers and not t.unchanged
        }
        for target in targets:
            holder = target.holder_among(going)
            if holder is not None and (target.ref.kind, target.ref.id) in going:
                target.note = service.with_holder_note(action, holder)


def _results(targets: Sequence[service.Target], outcomes: dict[int, str]) -> list[ItemResult]:
    results = []
    for index, target in enumerate(targets):
        outcome = outcomes[index]
        detail = None
        if outcome == "not_found":
            detail = "Không tìm thấy mục này (có thể đã bị xóa)."
        elif outcome == "refused":
            detail = " ".join(blocker.message for blocker in target.blockers)
        elif outcome == "unchanged":
            detail = "Mục đã ở trạng thái này."
        elif target.note is not None:
            detail = target.note
        results.append(
            ItemResult(
                kind=target.ref.kind,
                id=target.ref.id,
                label=target.label,
                outcome=outcome,  # type: ignore[arg-type]
                detail=detail,
                blockers=target.blockers,
            )
        )
    return results


def storage_client() -> "S3Client":
    """The object store; tests replace this function."""
    return get_s3_client()


def broker_client() -> "Redis":
    """The scan queue (Redis); tests replace this function."""
    return redis_client(get_settings().redis_url)


def run(
    session: Session,
    action: Action,
    refs: Sequence[ItemRef],
    *,
    confirmation: str | None = None,
) -> ActionResult:
    targets = service.load_targets(session, _unique(refs), lock=True)
    _assess_all(session, targets, action)
    outcomes: dict[int, str] = {}
    if action == "purge":
        expected = service.confirmation_text(targets)
        typed = (confirmation or "").strip()
        if expected is not None and typed != expected and len(targets) > 1:
            # Nothing is changed; the request's transaction (and its locks) is rolled back.
            raise PurgeScopeChanged(
                service.SCOPE_CHANGED
                if SELECTION_TEXT.fullmatch(typed)
                else service.SELECTION_MISMATCH
            )
        if expected is not None and typed != expected:
            for target in targets:
                if target.found and not target.blockers:
                    target.blockers.append(
                        Blocker(
                            code="confirmation", message=service.CONFIRMATION.format(text=expected)
                        )
                    )
        for index, target in enumerate(targets):
            outcomes[index] = (
                "not_found" if not target.found else "refused" if target.blockers else "done"
            )
        settings = get_settings()
        purged = service.purge_rows(
            session,
            targets,
            bucket=settings.s3_bucket,
            resweep=timedelta(seconds=settings.storage_resweep_seconds),
        )
        session.commit()
        pending, scheduled = _after_purge(session, purged)
    else:
        when = service.now()
        for index in service.holders_first(targets):
            target = targets[index]
            if target.note is not None:
                # It goes to the trash, or comes back, with its holder: no state of its own.
                outcomes[index] = "done"
            else:
                outcomes[index] = service.apply_state(target, action, when)
        session.commit()
        pending = scheduled = 0
    results = _results(targets, outcomes)
    return ActionResult(
        action=action,
        results=results,
        done=sum(1 for result in results if result.outcome == "done"),
        refused=sum(1 for result in results if result.outcome == "refused"),
        pending_storage_deletions=pending,
        scheduled_storage_deletions=scheduled,
    )


def _after_purge(session: Session, purged: service.Purged) -> tuple[int, int]:
    """Remove the deleted rows' queue messages and, for `PURGE_DRAIN_SECONDS` at most, their
    stored objects. Returns this deletion's recorded removals still left: those that are due
    (failed, or left to the API's drainer) and the second sweeps that wait for their time."""
    if purged.scan_ids:
        try:
            removed = queue.remove_scan_messages(broker_client(), [str(i) for i in purged.scan_ids])
            if removed:
                logger.info("Removed %d queue messages of deleted scans", removed)
        except Exception:  # the queue may be down; the integrity check reports what is left
            logger.warning("Could not clean the scan queue after a deletion", exc_info=True)
    if not purged.deletion_ids:
        return 0, 0
    bind = session.get_bind()
    try:
        outbox.drain(
            lambda: Session(bind),
            storage_client(),
            ids=purged.deletion_ids,
            deadline=time.monotonic() + PURGE_DRAIN_SECONDS,
        )
    except Exception:  # e.g. the store's client cannot be built: every removal stays recorded
        logger.warning("Could not remove the stored objects of a deletion yet", exc_info=True)
    return _left(session, purged.deletion_ids)


def _left(session: Session, ids: Sequence[uuid.UUID]) -> tuple[int, int]:
    """How many of these recorded removals are still due, and how many wait for later."""
    now = service.now()
    due = scheduled = 0
    with Session(session.get_bind()) as fresh:
        for part in service.chunks(ids):
            due += (
                fresh.scalar(
                    select(func.count())
                    .select_from(StorageDeletion)
                    .where(StorageDeletion.id.in_(part), outbox.due(now))
                )
                or 0
            )
            scheduled += (
                fresh.scalar(
                    select(func.count())
                    .select_from(StorageDeletion)
                    .where(StorageDeletion.id.in_(part), outbox.scheduled(now))
                )
                or 0
            )
    return due, scheduled


def trash_page(session: Session, *, limit: int, offset: int) -> dict[str, Any]:
    rows = service.trash_rows(session)
    return {
        "items": rows[offset : offset + limit],
        "total": len(rows),
        "limit": limit,
        "offset": offset,
    }
