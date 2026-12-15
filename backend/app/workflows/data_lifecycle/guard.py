"""Refuse new data for records that are archived or in the trash.

A scan, an upload, a retry or a reviewer verdict for a record in the trash would bring back into
use something the user put away, and a queued scan there would keep its project from being
deleted. The checks take a shared lock on the project row (and the snapshot row) in the
transaction that writes, and the trash takes an exclusive one, so a scan cannot be queued in a
project while it is being moved to the trash: one of the two waits for the other and sees its
result.
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.workflows.data_lifecycle.exceptions import RecordClosed

__all__ = ["RecordClosed", "ensure_not_trashed", "ensure_open_for_retry", "ensure_open_for_scans"]

PROJECT_TRASHED = "Dự án đang ở Thùng rác; khôi phục dự án trước khi thêm dữ liệu hay ghi kết luận."
PROJECT_ARCHIVED = "Dự án đang được lưu trữ; bỏ lưu trữ trước khi quét hay tải mã nguồn lên."
SNAPSHOT_TRASHED = "Bản mã nguồn này đang ở Thùng rác; khôi phục nó trước khi quét lại."
SNAPSHOT_ARCHIVED = "Bản mã nguồn này đang được lưu trữ; bỏ lưu trữ trước khi quét lại."
SCAN_TRASHED = "Lượt quét này đang ở Thùng rác; khôi phục nó trước."
SCAN_ARCHIVED = "Lượt quét này đang được lưu trữ; bỏ lưu trữ trước khi quét lại."


def _lock_project(session: Session, project_id: object) -> Project:
    project = session.scalars(
        select(Project)
        .where(Project.id == project_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).one()
    return project


def _lock_snapshot(session: Session, snapshot_id: object) -> SourceSnapshot:
    return session.scalars(
        select(SourceSnapshot)
        .where(SourceSnapshot.id == snapshot_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).one()


def _lock_scan(session: Session, scan_id: object) -> Scan:
    return session.scalars(
        select(Scan)
        .where(Scan.id == scan_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).one()


def ensure_open_for_scans(
    session: Session, project: Project, snapshot: SourceSnapshot | None = None
) -> None:
    """A new scan or upload: the project (and snapshot) must be neither archived nor trashed."""
    locked = _lock_project(session, project.id)
    if locked.trashed_at is not None:
        raise RecordClosed(PROJECT_TRASHED)
    if locked.archived_at is not None:
        raise RecordClosed(PROJECT_ARCHIVED)
    if snapshot is not None:
        held = _lock_snapshot(session, snapshot.id)
        if held.trashed_at is not None:
            raise RecordClosed(SNAPSHOT_TRASHED)
        if held.archived_at is not None:
            raise RecordClosed(SNAPSHOT_ARCHIVED)


def ensure_not_trashed(session: Session, scan: Scan) -> None:
    """A retry or a verdict: neither the scan nor its snapshot or project may be in the trash."""
    snapshot = session.get_one(SourceSnapshot, scan.snapshot_id)
    project = _lock_project(session, snapshot.project_id)
    if project.trashed_at is not None:
        raise RecordClosed(PROJECT_TRASHED)
    if _lock_snapshot(session, snapshot.id).trashed_at is not None:
        raise RecordClosed(SNAPSHOT_TRASHED)
    # The scan as stored now, not as the request loaded it before the lock.
    if _lock_scan(session, scan.id).trashed_at is not None:
        raise RecordClosed(SCAN_TRASHED)


def ensure_open_for_retry(session: Session, scan: Scan) -> None:
    """A retry is a new scan: nothing in its chain may be in the trash or archived."""
    ensure_not_trashed(session, scan)
    snapshot = session.get_one(SourceSnapshot, scan.snapshot_id)
    ensure_open_for_scans(session, session.get_one(Project, snapshot.project_id), snapshot)
    if _lock_scan(session, scan.id).archived_at is not None:
        raise RecordClosed(SCAN_ARCHIVED)
