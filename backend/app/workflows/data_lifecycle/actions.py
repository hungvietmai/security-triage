"""One request of data management: the impact preview, or an action over one or more records.

Every action reads and locks its records, decides per record (`service.assess`), changes the
allowed ones and commits once. Records that are refused are reported with their reasons and left
as they were; a bulk request therefore does what it can and says what it could not. A permanent
deletion is refused as a whole when the confirmation does not repeat the preview's text for the
records it would delete.
"""

import logging
import uuid
from collections.abc import Sequence
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.storage import get_s3_client
from app.core.worker_registry import redis_client
from app.workflows.data_lifecycle import outbox, queue, service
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


def _unique(refs: Sequence[ItemRef]) -> list[ItemRef]:
    seen: set[tuple[str, uuid.UUID]] = set()
    unique = []
    for ref in refs:
        if (ref.kind, ref.id) not in seen:
            seen.add((ref.kind, ref.id))
            unique.append(ref)
    return unique


def preview(session: Session, action: Action, refs: Sequence[ItemRef]) -> Impact:
    """What `action` would do to each record and in total; changes nothing."""
    bucket = get_settings().s3_bucket
    targets = service.load_targets(session, _unique(refs), lock=False)
    items = []
    for target in targets:
        service.assess(session, target, action)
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
                counts=service.target_counts(session, target, bucket)
                if target.found
                else ImpactCounts(),
            )
        )
    allowed = sum(1 for item in items if item.allowed)
    return Impact(
        action=action,
        items=items,
        totals=service.totals(session, targets, bucket) if allowed else ImpactCounts(),
        allowed=allowed,
        refused=len(items) - allowed,
        confirmation_text=service.confirmation_text(targets) if action == "purge" else None,
    )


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
    for target in targets:
        service.assess(session, target, action)
    outcomes: dict[int, str] = {}
    if action == "purge":
        expected = service.confirmation_text(targets)
        if expected is not None and (confirmation or "").strip() != expected:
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
        pending = _after_purge(session, purged)
    else:
        when = service.now()
        for index, target in enumerate(targets):
            outcomes[index] = service.apply_state(target, action, when)
        session.commit()
        pending = 0
    results = _results(targets, outcomes)
    return ActionResult(
        action=action,
        results=results,
        done=sum(1 for result in results if result.outcome == "done"),
        refused=sum(1 for result in results if result.outcome == "refused"),
        pending_storage_deletions=pending,
    )


def _after_purge(session: Session, purged: service.Purged) -> int:
    """Remove the deleted rows' objects and queue messages; the removals left for later."""
    if purged.scan_ids:
        try:
            removed = queue.remove_scan_messages(broker_client(), [str(i) for i in purged.scan_ids])
            if removed:
                logger.info("Removed %d queue messages of deleted scans", removed)
        except Exception:  # the queue may be down; the integrity check reports what is left
            logger.warning("Could not clean the scan queue after a deletion", exc_info=True)
    if not purged.deletion_ids:
        return 0
    bind = session.get_bind()
    try:
        drained = outbox.drain(lambda: Session(bind), storage_client(), ids=purged.deletion_ids)
    except Exception:  # e.g. the store's client cannot be built: every removal stays recorded
        logger.warning("Could not remove the stored objects of a deletion yet", exc_info=True)
        return len(purged.deletion_ids)
    return len(drained.failed)


def trash_page(session: Session, *, limit: int, offset: int) -> dict[str, Any]:
    rows = service.trash_rows(session)
    return {
        "items": rows[offset : offset + limit],
        "total": len(rows),
        "limit": limit,
        "offset": offset,
    }
