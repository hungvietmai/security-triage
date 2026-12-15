"""Integrity of the application's data across PostgreSQL, the object store, Redis and the scans.

`check` reports, without changing anything:

- **problems** (the command exits 1): rows whose parent row is missing; protected projects in the
  trash; queued or running scans in the trash; stored files a row names that are missing; objects
  under `snapshots/` that no snapshot names, or under `scans/<id>/` of a scan that does not exist
  (older than `grace`, so an upload or a scan writing now is not counted); queue messages, waiting
  or held by a worker, of scans that do not exist; queued scans older than `grace` with no message
  (the task was lost); removals recorded by a permanent deletion that are due and not done yet.
- **notes** (exit 0): files a scan wrote but never recorded (a failed or interrupted attempt; they
  go with the scan's folder when it is deleted), waiting messages of scans that already ended (the
  worker skips them), running scans whose lease has expired (the API interrupts them), objects
  outside the application's folders, and the second sweeps of deleted scans' folders that are not
  due yet. While such a sweep waits, a worker may still hold the deleted scan's message (it stops
  at its next step and writes nothing): that is a note too, and the folder is not an orphan.

Two separate repairs, never run by the check itself:

- `retry_pending` carries out the recorded removals that are due (the outbox rows a permanent
  deletion wrote): safe, it removes only what a deletion already decided to remove.
- `orphans` lists, and `delete_orphans` removes, the objects no row names and the waiting queue
  messages of scans that do not exist. That deletes data no deletion decided on, so the command
  prints the list first and asks for a confirmation (`scripts.check_integrity --delete-orphans`).
"""

import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import and_, select, text
from sqlalchemy.orm import Session

from app.features.projects.models import Project
from app.features.scans.models import Scan, ToolRun
from app.features.sources.models import SourceSnapshot
from app.features.storage.models import StorageDeletion
from app.workflows.data_lifecycle import outbox, queue

if TYPE_CHECKING:
    from redis import Redis
    from types_boto3_s3.client import S3Client

PREFIXES = ("snapshots/", "scans/")
DEFAULT_GRACE = timedelta(minutes=10)

# Each foreign key of the schema: (child table, condition naming the missing parent).
ORPHAN_QUERIES = {
    "source_snapshots → projects": "SELECT c.id FROM source_snapshots c LEFT JOIN projects p "
    "ON p.id = c.project_id WHERE p.id IS NULL",
    "scans → source_snapshots": "SELECT c.id FROM scans c LEFT JOIN source_snapshots p "
    "ON p.id = c.snapshot_id WHERE p.id IS NULL",
    "scans.retry_of → scans": "SELECT c.id FROM scans c LEFT JOIN scans p ON p.id = c.retry_of "
    "WHERE c.retry_of IS NOT NULL AND p.id IS NULL",
    "tool_runs → scans": "SELECT c.id FROM tool_runs c LEFT JOIN scans p ON p.id = c.scan_id "
    "WHERE p.id IS NULL",
    "findings → tool_runs": "SELECT c.id FROM findings c LEFT JOIN tool_runs p "
    "ON p.id = c.tool_run_id WHERE p.id IS NULL",
    "location_units → scans": "SELECT c.id FROM location_units c LEFT JOIN scans p "
    "ON p.id = c.scan_id WHERE p.id IS NULL",
    "unit_findings → location_units": "SELECT c.id FROM unit_findings c LEFT JOIN location_units p "
    "ON p.id = c.unit_id AND p.reconciler_version = c.reconciler_version WHERE p.id IS NULL",
    "unit_findings → findings": "SELECT c.id FROM unit_findings c LEFT JOIN findings p "
    "ON p.id = c.finding_id WHERE p.id IS NULL",
    "unit_assessments → location_units": "SELECT c.id FROM unit_assessments c "
    "LEFT JOIN location_units p ON p.id = c.unit_id WHERE p.id IS NULL",
    "unit_reviews → scans": "SELECT c.id FROM unit_reviews c LEFT JOIN scans p "
    "ON p.id = c.scan_id WHERE p.id IS NULL",
}


@dataclass
class Finding:
    code: str
    message: str
    items: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "count": len(self.items),
            "items": self.items[:50],
        }


@dataclass
class Report:
    problems: list[Finding] = field(default_factory=list)
    notes: list[Finding] = field(default_factory=list)
    checked: dict[str, int] = field(default_factory=dict)

    @property
    def clean(self) -> bool:
        return not self.problems

    def problem(self, code: str, message: str, items: list[str]) -> None:
        if items:
            self.problems.append(Finding(code, message, sorted(items)))

    def note(self, code: str, message: str, items: list[str]) -> None:
        if items:
            self.notes.append(Finding(code, message, sorted(items)))

    def as_dict(self) -> dict[str, Any]:
        return {
            "clean": self.clean,
            "checked": self.checked,
            "problems": [item.as_dict() for item in self.problems],
            "notes": [item.as_dict() for item in self.notes],
        }


@dataclass(frozen=True)
class StoredObject:
    bucket: str
    key: str
    modified: datetime | None


def list_objects(storage: "S3Client", bucket: str, prefix: str = "") -> Iterator[StoredObject]:
    token: str | None = None
    while True:
        arguments: dict[str, Any] = {"Bucket": bucket, "Prefix": prefix}
        if token:
            arguments["ContinuationToken"] = token
        listed: Any = storage.list_objects_v2(**arguments)
        for item in listed.get("Contents", []):
            modified = item.get("LastModified")
            if isinstance(modified, datetime) and modified.tzinfo is None:
                modified = modified.replace(tzinfo=UTC)
            yield StoredObject(bucket, item["Key"], modified)
        token = listed.get("NextContinuationToken")
        if not listed.get("IsTruncated") or not token:
            return


def _scan_of_key(key: str) -> str | None:
    """The scan id of a key under `scans/<id>/`, if it is one."""
    if not key.startswith("scans/"):
        return None
    name = key.split("/", 2)[1]
    try:
        return str(uuid.UUID(name))
    except ValueError:
        return None


@dataclass
class _Named:
    """Every object the rows name, and which scans and snapshots exist. A snapshot owns its archive
    key whatever its state; only a ready one (or one with a recorded digest) must have it stored."""

    snapshot_keys: dict[tuple[str, str], str] = field(default_factory=dict)
    expected: set[tuple[str, str]] = field(default_factory=set)
    scan_keys: dict[tuple[str, str], str] = field(default_factory=dict)
    scans: dict[str, str] = field(default_factory=dict)
    buckets: set[str] = field(default_factory=set)


def _named(session: Session, bucket: str) -> _Named:
    named = _Named(buckets={bucket})
    for snapshot in session.scalars(select(SourceSnapshot)):
        named.buckets.add(snapshot.bucket)
        # A snapshot being acquired (validating) may already have its archive stored: it is
        # owned, never an orphan, but it is not missing either while the row is not ready.
        named.snapshot_keys[(snapshot.bucket, snapshot.object_key)] = str(snapshot.id)
        if snapshot.status == "ready" or snapshot.sha256 is not None:
            named.expected.add((snapshot.bucket, snapshot.object_key))
        if snapshot.manifest_key:
            named.snapshot_keys[(snapshot.bucket, snapshot.manifest_key)] = str(snapshot.id)
            named.expected.add((snapshot.bucket, snapshot.manifest_key))
    for scan_id, status, artifacts in session.execute(select(Scan.id, Scan.status, Scan.artifacts)):
        named.scans[str(scan_id)] = status
        for entry in (artifacts or {}).values():
            if isinstance(entry, dict) and entry.get("key"):
                named.scan_keys[(bucket, entry["key"])] = str(scan_id)
    for scan_id, result_key, log_key in session.execute(
        select(ToolRun.scan_id, ToolRun.result_key, ToolRun.log_key)
    ):
        for key in (result_key, log_key):
            if key:
                named.scan_keys[(bucket, key)] = str(scan_id)
    return named


def _covered(deletions: list[StorageDeletion], stored: StoredObject) -> bool:
    for deletion in deletions:
        if deletion.bucket != stored.bucket:
            continue
        if deletion.kind == "object" and deletion.key == stored.key:
            return True
        if deletion.kind == "prefix" and stored.key.startswith(deletion.key):
            return True
    return False


@dataclass
class Inventory:
    orphans: list[StoredObject] = field(default_factory=list)
    unrecorded: list[StoredObject] = field(default_factory=list)
    other: list[StoredObject] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    listed: int = 0


def inventory(
    session: Session, storage: "S3Client", *, bucket: str, now: datetime, grace: timedelta
) -> Inventory:
    named = _named(session, bucket)
    pending = list(session.scalars(select(StorageDeletion)))
    result = Inventory()
    present: set[tuple[str, str]] = set()
    for name in sorted(named.buckets):
        for stored in list_objects(storage, name):
            result.listed += 1
            present.add((stored.bucket, stored.key))
            recent = stored.modified is not None and stored.modified > now - grace
            if (stored.bucket, stored.key) in named.snapshot_keys or (
                stored.bucket,
                stored.key,
            ) in named.scan_keys:
                continue
            if not stored.key.startswith(PREFIXES):
                result.other.append(stored)
                continue
            if _covered(pending, stored) or recent:
                continue
            scan = _scan_of_key(stored.key)
            if scan is not None and scan in named.scans:
                result.unrecorded.append(stored)
            else:
                result.orphans.append(stored)
    for (name, key), owner in {**named.snapshot_keys, **named.scan_keys}.items():
        must_exist = (name, key) in named.expected or (name, key) in named.scan_keys
        if must_exist and (name, key) not in present:
            result.missing.append(f"{name}/{key} (của {owner})")
    return result


def _utc(when: datetime) -> datetime:
    """A stored time in UTC (a SQLite row reads back naive: it was stored in UTC)."""
    return when.replace(tzinfo=UTC) if when.tzinfo is None else when.astimezone(UTC)


def _later(when: datetime | None, now: datetime) -> bool:
    """Whether a removal's `not_before` is still ahead."""
    return when is not None and _utc(when) > now


def _orphan_rows(session: Session) -> dict[str, list[str]]:
    return {
        relation: [str(row[0]) for row in session.execute(text(query))]
        for relation, query in ORPHAN_QUERIES.items()
    }


def check(
    session: Session,
    storage: "S3Client",
    broker: "Redis | None",
    *,
    bucket: str,
    now: datetime | None = None,
    grace: timedelta = DEFAULT_GRACE,
) -> Report:
    now = now or datetime.now(UTC)
    report = Report()
    for relation, ids in _orphan_rows(session).items():
        report.problem("orphan_rows", f"Dòng mồ côi {relation}: không còn dòng cha", ids)
    report.problem(
        "protected_in_trash",
        "Dự án được bảo vệ nhưng ở Thùng rác",
        [
            str(ident)
            for ident in session.scalars(
                select(Project.id).where(
                    Project.protection.is_not(None), Project.trashed_at.is_not(None)
                )
            )
        ],
    )
    active_in_trash = (
        select(Scan.id)
        .join(SourceSnapshot, SourceSnapshot.id == Scan.snapshot_id)
        .join(Project, Project.id == SourceSnapshot.project_id)
        .where(
            Scan.status.in_(("queued", "running")),
            (Scan.trashed_at.is_not(None))
            | (SourceSnapshot.trashed_at.is_not(None))
            | (Project.trashed_at.is_not(None)),
        )
    )
    report.problem(
        "active_scan_in_trash",
        "Lượt quét đang chờ hoặc đang chạy nằm trong Thùng rác",
        [str(ident) for ident in session.scalars(active_in_trash)],
    )

    stored = inventory(session, storage, bucket=bucket, now=now, grace=grace)
    report.checked["objects"] = stored.listed
    report.problem(
        "missing_objects", "Tệp được CSDL tham chiếu nhưng không có trong kho S3", stored.missing
    )
    report.problem(
        "orphan_objects",
        "Tệp trong kho S3 không thuộc dòng nào (bản mã nguồn hay lượt quét không còn)",
        [f"{item.bucket}/{item.key}" for item in stored.orphans],
    )
    report.note(
        "unrecorded_artifacts",
        "Tệp của lượt quét còn tồn tại nhưng chưa được ghi vào lượt quét (lần chạy thất bại hay "
        "bị gián đoạn); sẽ bị xóa cùng thư mục của lượt quét",
        [f"{item.bucket}/{item.key}" for item in stored.unrecorded],
    )
    report.note(
        "other_objects",
        "Tệp ngoài các thư mục của ứng dụng",
        [f"{item.bucket}/{item.key}" for item in stored.other],
    )

    rows = outbox.pending(session)
    delayed = [row for row in rows if _later(row["not_before"], now)]
    pending = [row for row in rows if not _later(row["not_before"], now)]
    report.checked["pending_deletions"] = len(pending)
    report.checked["scheduled_deletions"] = len(delayed)
    report.problem(
        "pending_deletions",
        "Tệp chờ xóa sau khi xóa vĩnh viễn (API tự thử lại; hoặc chạy với --retry-pending)",
        [
            f"{row['bucket']}/{row['key']} ({row['kind']}, {row['attempts']} lần: "
            f"{row['last_error'] or 'chưa thử'})"
            for row in pending
        ],
    )
    report.note(
        "scheduled_deletions",
        "Thư mục của lượt quét vừa xóa vĩnh viễn sẽ được quét dọn lại khi worker chắc chắn đã dừng",
        [
            f"{row['bucket']}/{row['key']} (lúc {_utc(row['not_before']):%Y-%m-%d %H:%M:%S} UTC)"
            for row in delayed
        ],
    )
    stopping = {scan for row in delayed if (scan := _scan_of_key(row["key"])) is not None}

    scans = {str(ident): status for ident, status in session.execute(select(Scan.id, Scan.status))}
    report.checked["scans"] = len(scans)
    if broker is not None:
        waiting = queue.queued(broker)
        held = queue.held(broker)
        report.checked["queue_messages"] = len(waiting)
        report.checked["held_messages"] = len(held)
        report.problem(
            "messages_for_missing_scans",
            "Thông điệp trong hàng đợi Redis của lượt quét không còn tồn tại",
            [item.scan_id for item in waiting if item.scan_id not in scans],
        )
        report.problem(
            "held_messages_for_missing_scans",
            "Tác vụ worker đang giữ của lượt quét không còn tồn tại",
            [
                item.scan_id
                for item in held
                if item.scan_id not in scans and item.scan_id not in stopping
            ],
        )
        report.note(
            "held_messages_for_deleted_scans",
            "Worker còn giữ tác vụ của lượt quét vừa xóa vĩnh viễn; nó dừng ở bước kế tiếp và "
            "không ghi gì",
            [
                item.scan_id
                for item in held
                if item.scan_id not in scans and item.scan_id in stopping
            ],
        )
        report.note(
            "messages_for_ended_scans",
            "Thông điệp chờ của lượt quét đã kết thúc (worker sẽ bỏ qua)",
            [
                f"{item.scan_id} ({scans[item.scan_id]})"
                for item in waiting
                if item.scan_id in scans and scans[item.scan_id] not in ("queued", "running")
            ],
        )
        with_message = {item.scan_id for item in waiting + held}
        lost = session.scalars(
            select(Scan.id).where(Scan.status == "queued", Scan.created_at < now - grace)
        )
        report.problem(
            "queued_without_message",
            "Lượt quét đang chờ nhưng không còn thông điệp trong hàng đợi (tác vụ mất tham chiếu)",
            [str(ident) for ident in lost if str(ident) not in with_message],
        )
    report.note(
        "expired_leases",
        "Lượt quét đang chạy đã hết hạn tín hiệu sống (API sẽ chuyển sang bị gián đoạn)",
        [
            str(ident)
            for ident in session.scalars(
                select(Scan.id).where(and_(Scan.status == "running", Scan.lease_expires_at < now))
            )
        ],
    )
    return report


def retry_pending(session_factory: Callable[[], Session], storage: "S3Client") -> outbox.Drained:
    """Carry out the recorded removals that are due; nothing else is removed."""
    return outbox.drain(session_factory, storage)


@dataclass
class Orphans:
    """What `delete_orphans` would remove: objects no row names (older than the grace period, not
    covered by a recorded removal) and waiting queue messages of scans that do not exist."""

    objects: list[StoredObject] = field(default_factory=list)
    messages: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not self.objects and not self.messages

    def lines(self) -> list[str]:
        return [f"tệp {item.bucket}/{item.key}" for item in self.objects] + [
            f"thông điệp hàng đợi của lượt quét {scan_id}" for scan_id in self.messages
        ]


def orphans(
    session: Session,
    storage: "S3Client",
    broker: "Redis | None",
    *,
    bucket: str,
    now: datetime | None = None,
    grace: timedelta = DEFAULT_GRACE,
) -> Orphans:
    now = now or datetime.now(UTC)
    found = Orphans(
        objects=inventory(session, storage, bucket=bucket, now=now, grace=grace).orphans
    )
    if broker is not None:
        scans = {str(ident) for ident in session.scalars(select(Scan.id))}
        found.messages = sorted(
            {item.scan_id for item in queue.queued(broker) if item.scan_id not in scans}
        )
    return found


@dataclass
class Deleted:
    objects: int = 0
    messages: int = 0


def delete_orphans(
    session_factory: Callable[[], Session],
    storage: "S3Client",
    broker: "Redis | None",
    confirmed: Orphans,
    *,
    bucket: str,
    now: datetime | None = None,
    grace: timedelta = DEFAULT_GRACE,
) -> Deleted:
    """Remove what was listed and confirmed, and is still an orphan now (a row may have come to
    name it meanwhile: it is then left alone)."""
    with session_factory() as session:
        still = orphans(session, storage, broker, bucket=bucket, now=now, grace=grace)
    done = Deleted()
    listed = {(item.bucket, item.key) for item in confirmed.objects}
    for item in still.objects:
        if (item.bucket, item.key) in listed:
            storage.delete_object(Bucket=item.bucket, Key=item.key)
            done.objects += 1
    if broker is not None:
        messages = [scan_id for scan_id in still.messages if scan_id in set(confirmed.messages)]
        done.messages = queue.remove_scan_messages(broker, messages)
    return done
