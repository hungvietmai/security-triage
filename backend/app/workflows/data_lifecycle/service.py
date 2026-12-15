"""Archive, trash, restore and permanently delete projects, snapshots and scans.

Levels and states (see `app.core.models.Lifecycle`): the state is written only on the record the
user acted on; what it holds follows it on read. So moving a project to the trash hides its
snapshots and scans, and restoring it brings back exactly those, while a scan the user had put in
the trash on its own stays there.

One request acts on holders first (project, then snapshot, then scan). A record trashed in the
same request as a record holding it gets no state of its own: it went with its holder and comes
back with it. A record restored in the same request as its holder is restored after it, so it is
not refused because its holder was still in the trash.

Rules, checked under row locks in the transaction that writes:

- archive / unarchive: any record not in the trash, protected or not;
- trash: not protected, not already inside a record in the trash, no queued or running scan;
- restore: in the trash itself, and not inside a record that is still in the trash;
- purge (permanent deletion): in the trash (itself or through what holds it), not protected, no
  queued or running scan, and the request repeats the confirmation text of the impact preview:
  the record's name for a request about one record; for a selection, the number of records and a
  short digest of exactly which ones are allowed, recomputed under the locks, so a selection whose
  allowed records changed since the preview is refused as a whole (`confirmation_text`).

A permanent deletion removes the rows in one transaction (the foreign keys cascade to tool runs,
findings, units, assessments, unit links and reviewer verdicts) and records in the same
transaction every stored object that goes with them (`StorageDeletion`). After the commit the
objects are removed (`outbox.drain`) and queue messages that still name a deleted scan are taken
off the queue (`queue.remove_scan_messages`). No endpoint removes a single alert, unit or finding.
"""

import hashlib
import logging
import uuid
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Select, delete, func, or_, select
from sqlalchemy.orm import Session

from app.features.findings.models import Finding
from app.features.projects.models import Project
from app.features.reviews.models import UnitReview
from app.features.scans.models import Scan, ToolRun
from app.features.sources.models import SourceSnapshot
from app.features.storage.models import StorageDeletion
from app.features.triage.models import LocationUnit, UnitAssessment
from app.workflows.data_lifecycle import visibility
from app.workflows.data_lifecycle.schemas import (
    Action,
    Blocker,
    ImpactCounts,
    ItemRef,
    LifecycleRead,
    Outcome,
    ScansByStatus,
)

logger = logging.getLogger(__name__)

ACTIVE_STATUSES = ("queued", "running")
_CHUNK = 1000

RESEARCH_PROTECTED = (
    "Dự án «{name}» chứa dữ liệu nghiên cứu được bảo vệ ({reason}). Không thể chuyển vào Thùng rác "
    "hay xóa vĩnh viễn; chỉ có thể lưu trữ."
)
USER_PROTECTED = (
    "Dự án «{name}» đang được bảo vệ{reason}. Bỏ bảo vệ trước khi chuyển vào Thùng rác hay xóa "
    "vĩnh viễn."
)
ACTIVE_SCANS = "Còn {count} lượt quét đang chờ hoặc đang chạy ({ids}). Hủy các lượt quét này trước."
IN_TRASH = "Mục này đang ở Thùng rác; khôi phục nó trước."
PARENT_IN_TRASH = "{holder} chứa mục này đang ở Thùng rác; khôi phục {holder_lower} trước."
NOT_IN_TRASH = "Chỉ xóa vĩnh viễn được mục đã ở Thùng rác; chuyển nó vào Thùng rác trước."
CONFIRMATION = "Xác nhận không khớp: hãy gõ đúng «{text}» để xóa vĩnh viễn."
SCOPE_CHANGED = (
    "Phạm vi xóa đã thay đổi so với bản xem trước (có mục nay bị chặn hay được phép). Không mục "
    "nào bị xóa: xem lại phạm vi rồi gõ câu xác nhận mới."
)
SELECTION_MISMATCH = (
    "Câu xác nhận không khớp với các mục được chọn. Không mục nào bị xóa: xem lại phạm vi rồi gõ "
    "đúng câu xác nhận của bản xem trước."
)
HOLDERS = {"project": "Dự án", "snapshot": "Bản mã nguồn"}
WITH_HOLDER = {
    "trash": "Chuyển vào Thùng rác cùng {holder} chứa nó; khôi phục {holder} là nó trở lại.",
    "restore": "Trở lại cùng {holder} chứa nó.",
}
# Holders first: a project before its snapshots, a snapshot before its scans.
DEPTH = {"project": 0, "snapshot": 1, "scan": 2}


def now() -> datetime:
    return datetime.now(UTC)


def chunks[T](values: Sequence[T], size: int = _CHUNK) -> Iterator[Sequence[T]]:
    for start in range(0, len(values), size):
        yield values[start : start + size]


def snapshot_label(snapshot: SourceSnapshot) -> str:
    return snapshot.upload_name or snapshot.source_coordinate or f"bản {str(snapshot.id)[:8]}"


def scan_label(scan: Scan) -> str:
    return f"lượt quét {str(scan.id)[:8]}"


@dataclass
class Target:
    """One requested record with what holds it, loaded (and locked) for an action."""

    ref: ItemRef
    project: Project | None = None
    snapshot: SourceSnapshot | None = None
    scan: Scan | None = None
    scan_ids: list[uuid.UUID] = field(default_factory=list)
    snapshot_ids: list[uuid.UUID] = field(default_factory=list)
    blockers: list[Blocker] = field(default_factory=list)
    unchanged: bool = False
    # For a record that goes to the trash, or comes back, with a holder in the same request.
    note: str | None = None

    @property
    def found(self) -> bool:
        return self.project is not None

    @property
    def record(self) -> Project | SourceSnapshot | Scan:
        record = {"project": self.project, "snapshot": self.snapshot, "scan": self.scan}[
            self.ref.kind
        ]
        assert record is not None
        return record

    @property
    def chain(self) -> list[tuple[str, Project | SourceSnapshot | Scan]]:
        chain: list[tuple[str, Project | SourceSnapshot | Scan]] = []
        if self.project is not None:
            chain.append(("project", self.project))
        if self.ref.kind in ("snapshot", "scan") and self.snapshot is not None:
            chain.append(("snapshot", self.snapshot))
        if self.ref.kind == "scan" and self.scan is not None:
            chain.append(("scan", self.scan))
        return chain

    @property
    def label(self) -> str | None:
        if not self.found:
            return None
        if self.ref.kind == "project":
            assert self.project is not None
            return self.project.name
        if self.ref.kind == "snapshot":
            assert self.snapshot is not None
            return snapshot_label(self.snapshot)
        assert self.scan is not None
        return scan_label(self.scan)

    @property
    def confirmation_text(self) -> str:
        return self.label or ""

    def lifecycle(self) -> LifecycleRead | None:
        if self.project is None:
            return None
        return visibility.lifecycle_of(self.chain, self.project)

    def parent_trashed(self, restored: Collection[uuid.UUID] = ()) -> str | None:
        """The kind of the record holding this one that is in the trash, if any; a record in
        `restored` (restored by the same request) is not."""
        for kind, record in self.chain[:-1]:
            if record.trashed_at is not None and record.id not in restored:
                return kind
        return None

    def holder_among(self, refs: Collection[tuple[str, uuid.UUID]]) -> str | None:
        """The kind of a record holding this one that is in `refs`, if any."""
        for kind, record in self.chain[:-1]:
            if (kind, record.id) in refs:
                return kind
        return None

    def in_trash(self) -> bool:
        return any(record.trashed_at is not None for _, record in self.chain)


def _lock[M](session: Session, model: type[M], ident: uuid.UUID, lock: bool) -> M | None:
    """The row, re-read under FOR UPDATE when `lock` (SQLite ignores the lock)."""
    if not lock:
        return session.get(model, ident)
    return session.get(model, ident, with_for_update=True, populate_existing=True)


def load_targets(session: Session, refs: Sequence[ItemRef], *, lock: bool) -> list[Target]:
    """Each requested record with its snapshot and project; locks projects first, in id order,
    so two requests over the same projects never wait for each other in a cycle."""
    targets = [Target(ref=ref) for ref in refs]
    project_of: dict[int, uuid.UUID] = {}
    for index, target in enumerate(targets):
        if target.ref.kind == "project":
            project_of[index] = target.ref.id
        elif target.ref.kind == "snapshot":
            owner = session.scalar(
                select(SourceSnapshot.project_id).where(SourceSnapshot.id == target.ref.id)
            )
            if owner is not None:
                project_of[index] = owner
        else:
            owner = session.scalar(
                select(SourceSnapshot.project_id)
                .join(Scan, Scan.snapshot_id == SourceSnapshot.id)
                .where(Scan.id == target.ref.id)
            )
            if owner is not None:
                project_of[index] = owner
    projects: dict[uuid.UUID, Project | None] = {
        ident: _lock(session, Project, ident, lock) for ident in sorted(set(project_of.values()))
    }
    for index, target in enumerate(targets):
        project_id = project_of.get(index)
        target.project = projects.get(project_id) if project_id is not None else None
        if target.project is None:
            continue
        if target.ref.kind == "snapshot":
            target.snapshot = _lock(session, SourceSnapshot, target.ref.id, lock)
            gone = target.snapshot is None
        elif target.ref.kind == "scan":
            target.scan = _lock(session, Scan, target.ref.id, lock)
            if target.scan is not None:
                # Read again too, not from the session's cache: whether the snapshot is in the
                # trash decides the action. No row lock: every action locks the project first.
                target.snapshot = session.get(
                    SourceSnapshot, target.scan.snapshot_id, populate_existing=lock
                )
            gone = target.scan is None
        else:
            gone = False
        if gone:  # deleted between the lookup and the lock
            target.project = None
            continue
        _scope(session, target)
    return targets


def _scope(session: Session, target: Target) -> None:
    """The snapshots and scans the record holds (itself included)."""
    if target.ref.kind == "project":
        target.snapshot_ids = list(
            session.scalars(
                select(SourceSnapshot.id).where(SourceSnapshot.project_id == target.ref.id)
            )
        )
        target.scan_ids = list(
            session.scalars(
                select(Scan.id)
                .join(SourceSnapshot, SourceSnapshot.id == Scan.snapshot_id)
                .where(SourceSnapshot.project_id == target.ref.id)
            )
        )
    elif target.ref.kind == "snapshot":
        target.snapshot_ids = [target.ref.id]
        target.scan_ids = list(
            session.scalars(select(Scan.id).where(Scan.snapshot_id == target.ref.id))
        )
    else:
        target.scan_ids = [target.ref.id]


def _protection_blocker(project: Project) -> Blocker | None:
    if project.protection == "research":
        return Blocker(
            code="protected",
            message=RESEARCH_PROTECTED.format(
                name=project.name, reason=project.protection_reason or "dữ liệu thực nghiệm"
            ),
        )
    if project.protection == "user":
        reason = f": {project.protection_reason}" if project.protection_reason else ""
        return Blocker(
            code="protected", message=USER_PROTECTED.format(name=project.name, reason=reason)
        )
    return None


def _active_scans_blocker(session: Session, target: Target) -> Blocker | None:
    active: list[uuid.UUID] = []
    for part in chunks(target.scan_ids):
        active += session.scalars(
            select(Scan.id).where(Scan.id.in_(part), Scan.status.in_(ACTIVE_STATUSES))
        )
    if not active:
        return None
    active.sort(key=str)
    shown = ", ".join(str(ident)[:8] for ident in active[:5]) + ("…" if len(active) > 5 else "")
    return Blocker(
        code="active_scans",
        message=ACTIVE_SCANS.format(count=len(active), ids=shown),
        scan_ids=active,
    )


def _parent_blocker(kind: str) -> Blocker:
    holder = HOLDERS[kind]
    return Blocker(
        code="parent_in_trash",
        message=PARENT_IN_TRASH.format(holder=holder, holder_lower=holder.lower()),
    )


def _protected_or_busy(session: Session, target: Target) -> None:
    """Protection refuses the trash and deletion whatever runs. Only for unprotected data are the
    queued or running scans a reason (`active_scans`), the one a user can remove by cancelling
    them: protected data must never be offered that, since cancelling would not unblock it."""
    assert target.project is not None
    blocker = _protection_blocker(target.project)
    if blocker is not None:
        target.blockers.append(blocker)
        return
    active = _active_scans_blocker(session, target)
    if active is not None:
        target.blockers.append(active)


def holders_first(targets: Sequence[Target]) -> list[int]:
    """The targets' indexes, projects first, then snapshots, then scans (stable)."""
    return sorted(range(len(targets)), key=lambda index: DEPTH[targets[index].ref.kind])


def with_holder_note(action: str, kind: str) -> str:
    return WITH_HOLDER[action].format(holder=HOLDERS[kind].lower())


def assess(
    session: Session,
    target: Target,
    action: Action,
    *,
    restored: Collection[uuid.UUID] = (),
) -> None:
    """Fill the target's blockers (and whether the action would change nothing) for `action`.
    `restored`: records the same request restores before this one."""
    target.blockers, target.unchanged, target.note = [], False, None
    if not target.found:
        return
    assert target.project is not None
    record = target.record
    parent = target.parent_trashed(restored)
    if action in ("archive", "unarchive"):
        if record.trashed_at is not None:
            target.blockers.append(Blocker(code="in_trash", message=IN_TRASH))
        elif parent is not None:
            target.blockers.append(_parent_blocker(parent))
        else:
            target.unchanged = (record.archived_at is not None) == (action == "archive")
    elif action == "trash":
        if record.trashed_at is not None:
            target.unchanged = True
            return
        if parent is not None:
            target.blockers.append(_parent_blocker(parent))
        _protected_or_busy(session, target)
    elif action == "restore":
        if parent is not None:
            target.blockers.append(_parent_blocker(parent))
        elif record.trashed_at is None:
            target.unchanged = True
    else:  # purge
        if not target.in_trash():
            target.blockers.append(Blocker(code="not_in_trash", message=NOT_IN_TRASH))
        _protected_or_busy(session, target)


def selection_digest(targets: Sequence[Target]) -> str:
    """Six hex digits naming exactly these records (kind and id, in a fixed order)."""
    names = sorted(f"{target.ref.kind}:{target.ref.id}" for target in targets)
    return hashlib.sha256("\n".join(names).encode()).hexdigest()[:6]


def confirmation_text(targets: Sequence[Target]) -> str | None:
    """What a permanent deletion must repeat: the name of the one record a request names, or for
    a selection "xóa vĩnh viễn N mục #<digest>" over the records it would delete. The digest binds
    the confirmation to that set: if another set is allowed when the deletion runs (a record was
    restored, a scan ended), the text differs and nothing is deleted."""
    allowed = [target for target in targets if target.found and not target.blockers]
    if not allowed:
        return None
    if len(targets) == 1:
        return allowed[0].confirmation_text
    return f"xóa vĩnh viễn {len(allowed)} mục #{selection_digest(allowed)}"


# -- impact -------------------------------------------------------------------------------------


def _count(
    session: Session, statement: Callable[[Sequence[uuid.UUID]], Any], ids: Sequence[uuid.UUID]
) -> int:
    return sum(session.scalar(statement(part)) or 0 for part in chunks(ids))


@dataclass
class StoredObject:
    bucket: str
    key: str
    size: int


def scan_objects(
    session: Session, scan_ids: Sequence[uuid.UUID], bucket: str
) -> dict[str, StoredObject]:
    """The objects the scans' rows name: their artifacts and their tool runs' SARIF and logs."""
    objects: dict[str, StoredObject] = {}
    for part in chunks(scan_ids):
        artifacts: dict[str, Any]
        for artifacts in session.scalars(select(Scan.artifacts).where(Scan.id.in_(part))):
            entry: Any
            for entry in (artifacts or {}).values():
                if isinstance(entry, dict) and entry.get("key"):
                    objects[entry["key"]] = StoredObject(
                        bucket, entry["key"], int(entry.get("size") or 0)
                    )
        for result_key, log_key in session.execute(
            select(ToolRun.result_key, ToolRun.log_key).where(ToolRun.scan_id.in_(part))
        ):
            for key in (result_key, log_key):
                if key and key not in objects:
                    objects[key] = StoredObject(bucket, key, 0)
    return objects


def _archives(
    session: Session, snapshot_ids: Sequence[uuid.UUID]
) -> tuple[list[tuple[SourceSnapshot, bool]], set[tuple[str, str]]]:
    """Each snapshot of the set with whether its archive is also named by a snapshot outside the
    set (then it is kept); and the (bucket, key) of every archive and manifest to remove."""
    inside = set(snapshot_ids)
    snapshots: list[SourceSnapshot] = []
    for part in chunks(list(inside)):
        snapshots += session.scalars(select(SourceSnapshot).where(SourceSnapshot.id.in_(part)))
    result: list[tuple[SourceSnapshot, bool]] = []
    removable: set[tuple[str, str]] = set()
    for snapshot in snapshots:
        keys = [key for key in (snapshot.object_key, snapshot.manifest_key) if key]
        shared = False
        for key in keys:
            users = set(
                session.scalars(
                    select(SourceSnapshot.id).where(
                        SourceSnapshot.bucket == snapshot.bucket,
                        or_(SourceSnapshot.object_key == key, SourceSnapshot.manifest_key == key),
                    )
                )
            )
            if users - inside:
                shared = shared or key == snapshot.object_key
            else:
                removable.add((snapshot.bucket, key))
        result.append((snapshot, shared))
    return result, removable


class UnrecordedFiles:
    """The files under scan folders (`scans/<id>/`) that no row names, listed once per scan.

    A scan folder may hold files an attempt wrote and never recorded (it failed or was
    interrupted before); they go with the folder. Listing is bounded: more than `limit` scans,
    or an object store that cannot be read, gives None ("may exist")."""

    def __init__(
        self,
        session: Session,
        storage: Callable[[], Any],
        *,
        bucket: str,
        limit: int,
    ) -> None:
        self.session, self.storage, self.bucket, self.limit = session, storage, bucket, limit
        self._listed: dict[uuid.UUID, tuple[int, int]] = {}
        self._failed = False

    def _list(self, scan_id: uuid.UUID, named: set[str]) -> tuple[int, int]:
        files = size = 0
        token: str | None = None
        client = self.storage()
        while True:
            arguments: dict[str, Any] = {"Bucket": self.bucket, "Prefix": f"scans/{scan_id}/"}
            if token:
                arguments["ContinuationToken"] = token
            listed = client.list_objects_v2(**arguments)
            for item in listed.get("Contents", []):
                if item.get("Key") not in named:
                    files += 1
                    size += int(item.get("Size") or 0)
            token = listed.get("NextContinuationToken")
            if not listed.get("IsTruncated") or not token:
                return files, size

    def count(self, scan_ids: Sequence[uuid.UUID]) -> tuple[int, int] | None:
        if self._failed or len(scan_ids) > self.limit:
            return None
        missing = [ident for ident in scan_ids if ident not in self._listed]
        if missing:
            named = set(scan_objects(self.session, missing, self.bucket))
            try:
                for ident in missing:
                    self._listed[ident] = self._list(ident, named)
            except Exception:  # the store may be down: say the files may exist
                logger.warning("Could not list scan folders for a preview", exc_info=True)
                self._failed = True
                return None
        files = sum(self._listed[ident][0] for ident in scan_ids)
        return files, sum(self._listed[ident][1] for ident in scan_ids)


def impact_counts(
    session: Session,
    *,
    project_ids: Iterable[uuid.UUID],
    snapshot_ids: Iterable[uuid.UUID],
    scan_ids: Iterable[uuid.UUID],
    bucket: str,
    unrecorded: UnrecordedFiles | None = None,
) -> ImpactCounts:
    scans = sorted(set(scan_ids), key=str)
    snapshots = sorted(set(snapshot_ids), key=str)
    counts = ImpactCounts(
        projects=len(set(project_ids)), snapshots=len(snapshots), scans=len(scans)
    )
    statuses: dict[str, int] = {}
    for part in chunks(scans):
        for status, count in session.execute(
            select(Scan.status, func.count()).where(Scan.id.in_(part)).group_by(Scan.status)
        ):
            statuses[status] = statuses.get(status, 0) + count
    counts.scans_by_status = ScansByStatus(**statuses)
    counts.units = _count(
        session,
        lambda part: (
            select(func.count()).select_from(LocationUnit).where(LocationUnit.scan_id.in_(part))
        ),
        scans,
    )

    def assessed(part: Sequence[uuid.UUID]) -> Select[Any]:
        return (
            select(func.count())
            .select_from(UnitAssessment)
            .join(LocationUnit, LocationUnit.id == UnitAssessment.unit_id)
            .where(LocationUnit.scan_id.in_(part))
        )

    counts.assessments = _count(session, assessed, scans)
    counts.dossiers = _count(
        session,
        lambda part: assessed(part).where(
            UnitAssessment.evidence["dossier"].as_string().is_not(None)
        ),
        scans,
    )
    counts.findings = _count(
        session,
        lambda part: (
            select(func.count())
            .select_from(Finding)
            .join(ToolRun, ToolRun.id == Finding.tool_run_id)
            .where(ToolRun.scan_id.in_(part))
        ),
        scans,
    )
    counts.tool_runs = _count(
        session,
        lambda part: select(func.count()).select_from(ToolRun).where(ToolRun.scan_id.in_(part)),
        scans,
    )
    counts.reviews = _count(
        session,
        lambda part: (
            select(func.count()).select_from(UnitReview).where(UnitReview.scan_id.in_(part))
        ),
        scans,
    )
    objects = scan_objects(session, scans, bucket)
    counts.artifact_files = len(objects)
    counts.artifact_bytes = sum(item.size for item in objects.values())
    sarif = [item for item in objects.values() if item.key.endswith(".sarif")]
    counts.sarif_files = len(sarif)
    counts.sarif_bytes = sum(item.size for item in sarif)
    archives, _ = _archives(session, snapshots)
    stored = [
        (snapshot, shared)
        for snapshot, shared in archives
        if snapshot.sha256 or snapshot.status == "ready"
    ]
    counts.archives = len(stored)
    counts.archive_bytes = sum(
        snapshot.size_bytes or 0 for snapshot, shared in stored if not shared
    )
    counts.shared_archives = sum(1 for _, shared in stored if shared)
    if unrecorded is not None:
        found = unrecorded.count(scans)
        if found is not None:
            counts.unrecorded_files, counts.unrecorded_bytes = found
    return counts


def target_counts(
    session: Session, target: Target, bucket: str, *, unrecorded: UnrecordedFiles | None = None
) -> ImpactCounts:
    return impact_counts(
        session,
        project_ids=[target.ref.id] if target.ref.kind == "project" else [],
        snapshot_ids=target.snapshot_ids,
        scan_ids=target.scan_ids,
        bucket=bucket,
        unrecorded=unrecorded,
    )


def totals(
    session: Session,
    targets: Sequence[Target],
    bucket: str,
    *,
    unrecorded: UnrecordedFiles | None = None,
) -> ImpactCounts:
    allowed = [target for target in targets if target.found and not target.blockers]
    return impact_counts(
        session,
        project_ids=[t.ref.id for t in allowed if t.ref.kind == "project"],
        snapshot_ids=[ident for t in allowed for ident in t.snapshot_ids],
        scan_ids=[ident for t in allowed for ident in t.scan_ids],
        bucket=bucket,
        unrecorded=unrecorded,
    )


# -- state changes ------------------------------------------------------------------------------


def apply_state(target: Target, action: Action, when: datetime) -> Outcome:
    """Archive, unarchive, trash or restore one assessed target (not purge)."""
    if not target.found:
        return "not_found"
    if target.blockers:
        return "refused"
    if target.unchanged:
        return "unchanged"
    record = target.record
    if action == "archive":
        record.archived_at = when
    elif action == "unarchive":
        record.archived_at = None
    elif action == "trash":
        record.trashed_at = when
    elif action == "restore":
        record.trashed_at = None
    else:  # pragma: no cover - purge goes through purge_rows
        raise ValueError(action)
    return "done"


@dataclass
class Purged:
    scan_ids: list[uuid.UUID]
    deletion_ids: list[uuid.UUID]


def recently_held(
    session: Session, scan_ids: Sequence[uuid.UUID], *, since: datetime
) -> list[uuid.UUID]:
    """Scans a worker claimed that ended after `since` (or never recorded their end): their
    worker may still be finishing an upload it started while it held the scan."""
    held: list[uuid.UUID] = []
    for part in chunks(scan_ids):
        held += session.scalars(
            select(Scan.id).where(
                Scan.id.in_(part),
                Scan.started_at.is_not(None),
                or_(Scan.finished_at.is_(None), Scan.finished_at > since),
            )
        )
    return held


def purge_rows(
    session: Session,
    targets: Sequence[Target],
    *,
    bucket: str,
    resweep: timedelta = timedelta(0),
    when: datetime | None = None,
) -> Purged:
    """Delete the allowed targets' rows and record their stored objects, in the caller's
    transaction. The caller commits; nothing is removed from the object store here.

    A queued or running scan is never deleted, but its worker may have started an upload just
    before the scan was cancelled; such an upload can land after the folder is removed. So the
    folder of a scan held within `resweep` is recorded a second time, due only after `resweep`:
    by then the upload has landed or failed, and the second sweep removes what landed."""
    when = when or now()
    allowed = [target for target in targets if target.found and not target.blockers]
    scan_ids = sorted({ident for t in allowed for ident in t.scan_ids}, key=str)
    snapshot_ids = sorted({ident for t in allowed for ident in t.snapshot_ids}, key=str)
    project_ids = sorted({t.ref.id for t in allowed if t.ref.kind == "project"}, key=str)
    deletions: list[StorageDeletion] = []
    for scan_id in scan_ids:
        deletions.append(
            StorageDeletion(
                bucket=bucket, key=f"scans/{scan_id}/", kind="prefix", origin=f"scan {scan_id}"
            )
        )
    if resweep > timedelta(0):
        for scan_id in sorted(recently_held(session, scan_ids, since=when - resweep), key=str):
            deletions.append(
                StorageDeletion(
                    bucket=bucket,
                    key=f"scans/{scan_id}/",
                    kind="prefix",
                    origin=f"scan {scan_id}: quét lại sau khi worker dừng",
                    not_before=when + resweep,
                )
            )
    for key, item in scan_objects(session, scan_ids, bucket).items():
        # Every artifact the worker writes lies under its scan's folder; one that does not is
        # removed on its own, unless a remaining tool run still names it.
        if any(key.startswith(f"scans/{scan_id}/") for scan_id in scan_ids):
            continue
        deletions.append(
            StorageDeletion(bucket=item.bucket, key=key, kind="object", origin="scan artifact")
        )
    _, archives = _archives(session, snapshot_ids)
    for archive_bucket, key in sorted(archives):
        deletions.append(
            StorageDeletion(
                bucket=archive_bucket, key=key, kind="object", origin="snapshot archive"
            )
        )
    session.add_all(deletions)
    session.flush()
    for part in chunks(scan_ids):
        session.execute(delete(Scan).where(Scan.id.in_(part)))
    for part in chunks(snapshot_ids):
        session.execute(delete(SourceSnapshot).where(SourceSnapshot.id.in_(part)))
    for part in chunks(project_ids):
        session.execute(delete(Project).where(Project.id.in_(part)))
    session.flush()
    return Purged(scan_ids=scan_ids, deletion_ids=[item.id for item in deletions])


# -- trash list ---------------------------------------------------------------------------------


def trash_rows(session: Session) -> list[dict[str, Any]]:
    """Every record in the trash itself, most recently trashed first."""
    items: list[dict[str, Any]] = []
    for project in session.scalars(select(Project).where(Project.trashed_at.is_not(None))):
        snapshots = session.scalar(
            select(func.count())
            .select_from(SourceSnapshot)
            .where(SourceSnapshot.project_id == project.id)
        )
        scans = session.scalar(
            select(func.count())
            .select_from(Scan)
            .join(SourceSnapshot, SourceSnapshot.id == Scan.snapshot_id)
            .where(SourceSnapshot.project_id == project.id)
        )
        items.append(
            {
                "kind": "project",
                "id": project.id,
                "label": project.name,
                "project_id": project.id,
                "project_name": project.name,
                "trashed_at": project.trashed_at,
                "inside_trash": False,
                "snapshots": snapshots or 0,
                "scans": scans or 0,
            }
        )
    for snapshot, project in session.execute(
        select(SourceSnapshot, Project)
        .join(Project, Project.id == SourceSnapshot.project_id)
        .where(SourceSnapshot.trashed_at.is_not(None))
    ):
        scans = session.scalar(
            select(func.count()).select_from(Scan).where(Scan.snapshot_id == snapshot.id)
        )
        items.append(
            {
                "kind": "snapshot",
                "id": snapshot.id,
                "label": snapshot_label(snapshot),
                "project_id": project.id,
                "project_name": project.name,
                "trashed_at": snapshot.trashed_at,
                "inside_trash": project.trashed_at is not None,
                "snapshots": 0,
                "scans": scans or 0,
            }
        )
    for scan, snapshot, project in session.execute(
        select(Scan, SourceSnapshot, Project)
        .join(SourceSnapshot, SourceSnapshot.id == Scan.snapshot_id)
        .join(Project, Project.id == SourceSnapshot.project_id)
        .where(Scan.trashed_at.is_not(None))
    ):
        profile = scan.config.get("profile_id") or scan.config.get("profile")
        items.append(
            {
                "kind": "scan",
                "id": scan.id,
                "label": f"{scan_label(scan)} · {profile}" if profile else scan_label(scan),
                "project_id": project.id,
                "project_name": project.name,
                "trashed_at": scan.trashed_at,
                "inside_trash": project.trashed_at is not None or snapshot.trashed_at is not None,
                "snapshots": 0,
                "scans": 1,
            }
        )
    items.sort(key=lambda item: (item["trashed_at"], str(item["id"])), reverse=True)
    return items


def set_protection(project: Project, protection: str | None, reason: str | None) -> None:
    project.protection = protection
    project.protection_reason = reason if protection is not None else None
