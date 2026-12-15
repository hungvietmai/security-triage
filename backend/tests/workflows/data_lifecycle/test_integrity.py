"""The integrity check across PostgreSQL, the object store and the Redis queue, and its repairs.

`scripts.check_integrity` is run as the command line runs it (its exit code and output), with the
object store and Redis replaced by fakes at the script's boundary. The report changes nothing;
`--retry-pending` only carries out recorded removals; `--delete-orphans` lists what no row names
and deletes it only once confirmed (`--yes` or "yes" at a terminal).
"""

import json
import uuid
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.features.storage.models import StorageDeletion
from app.workflows.data_lifecycle import integrity
from scripts import check_integrity
from tests.workflows.data_lifecycle.support import (
    BUCKET,
    MemoryQueue,
    MemoryStore,
    seed_tree,
)

API = "/api/v1"


@pytest.fixture
def command(
    engine: Engine, store: MemoryStore, broker: MemoryQueue, monkeypatch: pytest.MonkeyPatch
) -> Any:
    monkeypatch.setattr(check_integrity, "SessionLocal", lambda: Session(engine))
    monkeypatch.setattr(check_integrity, "get_s3_client", lambda: store)
    monkeypatch.setattr(check_integrity, "_broker", lambda skip: None if skip else broker)
    return check_integrity.main


def codes(report: integrity.Report) -> dict[str, list[str]]:
    return {item.code: item.items for item in report.problems}


def note_codes(report: integrity.Report) -> dict[str, list[str]]:
    return {item.code: item.items for item in report.notes}


@contextmanager
def foreign_keys_off(engine: Engine) -> Generator[Any]:
    """Write rows the foreign keys would refuse, as a damaged database holds them."""
    if engine.dialect.name == "sqlite":
        with engine.connect() as connection:
            connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
        try:
            with engine.begin() as connection:
                yield connection
        finally:
            with engine.connect() as connection:
                connection.exec_driver_sql("PRAGMA foreign_keys=ON")
    else:
        with engine.begin() as connection:
            connection.exec_driver_sql("SET LOCAL session_replication_role = replica")
            yield connection


def test_seeded_data_and_a_full_purge_leave_a_clean_report(
    client: TestClient,
    session: Session,
    store: MemoryStore,
    broker: MemoryQueue,
    command: Any,
    capsys: pytest.CaptureFixture[str],
) -> None:
    tree = seed_tree(session, store, statuses=("completed", "cancelled"))
    seed_tree(session, store, name="Khác", coordinate="npm:k@1.0.0")
    broker.push_scan(str(tree.scan_ids[1]))
    assert command([]) == 0
    output = capsys.readouterr().out
    assert "Kết quả: sạch" in output
    assert "messages_for_ended_scans" in output  # a note: the worker skips it

    assert client.post(f"{API}/data/projects/{tree.project_id}/trash").status_code == 200
    purged = client.post(
        f"{API}/data/projects/{tree.project_id}/purge", json={"confirmation": "Dự án thử"}
    )
    assert purged.status_code == 200
    assert command(["--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["clean"] is True and report["notes"] == []
    assert report["checked"]["objects"] == 3 and report["checked"]["pending_deletions"] == 0


def test_orphans_and_missing_objects_are_problems_and_only_a_confirmed_deletion_removes_them(
    session: Session,
    store: MemoryStore,
    broker: MemoryQueue,
    command: Any,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tree = seed_tree(session, store)
    gone_scan = uuid.uuid4()
    store.put_object(Bucket=BUCKET, Key=f"scans/{gone_scan}/python/codeql.sarif", Body=b"{}")
    store.put_object(Bucket=BUCKET, Key="snapshots/forgotten.tgz", Body=b"x")
    # Written a minute ago: an upload or a scan may be about to record it.
    recent = datetime.now(UTC) - timedelta(minutes=1)
    store.put_object(Bucket=BUCKET, Key="snapshots/uploading.tgz", Body=b"x", modified=recent)
    store.put_object(Bucket=BUCKET, Key=f"scans/{tree.scan_ids[0]}/python/extra.log", Body=b"x")
    store.put_object(Bucket=BUCKET, Key="readme.txt", Body=b"x")
    archive = session.get_one(SourceSnapshot, tree.snapshot_ids[0])
    store.objects.pop((archive.bucket, archive.object_key))

    report = integrity.check(session, store, broker, bucket=BUCKET)  # type: ignore[arg-type]
    problems = codes(report)
    assert problems["orphan_objects"] == [
        f"{BUCKET}/scans/{gone_scan}/python/codeql.sarif",
        f"{BUCKET}/snapshots/forgotten.tgz",
    ]
    assert problems["missing_objects"] == [
        f"{archive.bucket}/{archive.object_key} (của {archive.id})"
    ]
    notes = note_codes(report)
    assert notes["unrecorded_artifacts"] == [f"{BUCKET}/scans/{tree.scan_ids[0]}/python/extra.log"]
    assert notes["other_objects"] == [f"{BUCKET}/readme.txt"]
    assert command([]) == 1
    assert "VẤN ĐỀ: [orphan_objects]" in capsys.readouterr().out

    orphans = {f"scans/{gone_scan}/python/codeql.sarif", "snapshots/forgotten.tgz"}
    # Retrying the recorded removals never touches what no deletion decided to remove.
    assert command(["--retry-pending"]) == 1
    assert orphans <= store.keys()
    # Without a terminal and without --yes: listed, nothing deleted.
    assert command(["--delete-orphans"]) == 2
    captured = capsys.readouterr()
    assert f"tệp {BUCKET}/snapshots/forgotten.tgz" in captured.out
    assert "Không có terminal để hỏi" in captured.err
    assert orphans <= store.keys()
    # At a terminal, any answer but "yes" deletes nothing.
    monkeypatch.setattr(check_integrity, "_ask", lambda prompt: "y")
    assert command(["--delete-orphans"]) == 1
    assert orphans <= store.keys()
    monkeypatch.setattr(check_integrity, "_ask", lambda prompt: " YES ")
    assert command(["--delete-orphans"]) == 1  # the missing archive cannot be repaired
    output = capsys.readouterr().out
    assert "Sẽ xóa 2 mục không thuộc dòng nào:" in output
    assert "Đã xóa 2 tệp mồ côi" in output
    assert "orphan_objects" not in output and "missing_objects" in output
    assert not orphans & store.keys()
    assert "snapshots/uploading.tgz" in store.keys()
    assert f"scans/{tree.scan_ids[0]}/python/extra.log" in store.keys()  # unrecorded: kept


def test_repair_was_split_and_names_the_two_options(
    command: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as stopped:
        command(["--repair"])
    assert stopped.value.code == 2
    error = capsys.readouterr().err
    assert "--retry-pending" in error and "--delete-orphans" in error
    with pytest.raises(SystemExit):
        command(["--yes"])


def test_queue_messages_and_lost_tasks(
    session: Session, store: MemoryStore, broker: MemoryQueue, command: Any
) -> None:
    tree = seed_tree(session, store, statuses=("queued", "queued", "running", "completed"))
    old_queued, new_queued, running, completed = (str(i) for i in tree.scan_ids)
    session.get_one(Scan, tree.scan_ids[0]).created_at = datetime.now(UTC) - timedelta(hours=1)
    session.get_one(Scan, tree.scan_ids[1]).created_at = datetime.now(UTC)
    session.get_one(Scan, tree.scan_ids[2]).lease_expires_at = datetime.now(UTC) - timedelta(
        minutes=5
    )
    session.commit()
    missing = str(uuid.uuid4())
    broker.push_scan(missing)
    broker.push_scan(completed)
    broker.hold_scan(running)
    broker.hold_scan(str(uuid.uuid4()))

    report = integrity.check(session, store, broker, bucket=BUCKET)  # type: ignore[arg-type]
    problems = codes(report)
    assert problems["messages_for_missing_scans"] == [missing]
    assert len(problems["held_messages_for_missing_scans"]) == 1
    assert problems["queued_without_message"] == [old_queued]  # the new one may be in flight
    assert new_queued not in str(report.as_dict())
    notes = note_codes(report)
    assert notes["messages_for_ended_scans"] == [f"{completed} (completed)"]
    assert notes["expired_leases"] == [running]

    assert command(["--retry-pending", "--grace-minutes", "10"]) == 1
    assert sorted(broker.queued_scans()) == sorted([missing, completed])  # untouched
    assert command(["--delete-orphans", "--yes", "--grace-minutes", "10"]) == 1
    assert broker.queued_scans() == [completed]
    assert command(["--no-redis"]) == 0


def test_pending_removals_are_problems_until_retried(
    session: Session, store: MemoryStore, broker: MemoryQueue, command: Any
) -> None:
    store.put_object(
        Bucket=BUCKET, Key="scans/0f0f0f0f-0000-0000-0000-000000000000/a.sarif", Body=b"x"
    )
    session.add(
        StorageDeletion(
            bucket=BUCKET,
            key="scans/0f0f0f0f-0000-0000-0000-000000000000/",
            kind="prefix",
            origin="scan",
            attempts=2,
            last_error="StoreDown: object store unavailable",
        )
    )
    session.commit()
    report = integrity.check(session, store, broker, bucket=BUCKET)  # type: ignore[arg-type]
    # The object is covered by its recorded removal: it is pending, not an orphan.
    assert set(codes(report)) == {"pending_deletions"}
    assert "2 lần: StoreDown" in codes(report)["pending_deletions"][0]
    assert "--retry-pending" in report.problems[0].message
    assert command(["--retry-pending"]) == 0
    assert store.keys() == set()


def test_rows_without_their_parent_and_scans_running_in_the_trash(
    engine: Engine, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    tree = seed_tree(session, store, statuses=("completed", "failed"))
    session.get_one(SourceSnapshot, tree.snapshot_ids[0]).trashed_at = datetime.now(UTC)
    session.commit()
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE scans SET status = 'running' WHERE id = :id"),
            {"id": tree.scan_ids[1].hex if engine.dialect.name == "sqlite" else tree.scan_ids[1]},
        )
    orphan = uuid.uuid4()
    with foreign_keys_off(engine) as connection:
        connection.execute(
            text(
                "INSERT INTO tool_runs (id, scan_id, tool, language, attempt, status, config) "
                "VALUES (:id, :scan, 'semgrep', 'python', 1, 'completed', '{}')"
            ),
            {
                "id": orphan.hex if engine.dialect.name == "sqlite" else orphan,
                "scan": uuid.uuid4().hex if engine.dialect.name == "sqlite" else uuid.uuid4(),
            },
        )
    session.expire_all()
    report = integrity.check(session, store, None, bucket=BUCKET)  # type: ignore[arg-type]
    problems = codes(report)
    assert problems["active_scan_in_trash"] == [str(tree.scan_ids[1])]
    assert len(problems["orphan_rows"]) == 1
    assert "tool_runs → scans" in report.problems[0].message
    assert "queue_messages" not in report.checked


def test_a_snapshot_being_acquired_owns_its_archive_and_orphan_deletion_keeps_it(
    session: Session, store: MemoryStore, broker: MemoryQueue, command: Any
) -> None:
    """The worker stores a named source before it marks the snapshot ready: that archive is the
    row's, not an orphan, and --delete-orphans must leave it; a validating row without one is fine
    too."""
    tree = seed_tree(session, store, statuses=("failed",))
    snapshot = session.get_one(SourceSnapshot, tree.snapshot_ids[0])
    snapshot.status, snapshot.sha256 = "validating", None
    waiting = seed_tree(session, store, name="Chờ tải", coordinate="npm:w@1.0.0", statuses=())
    pending = session.get_one(SourceSnapshot, waiting.snapshot_ids[0])
    pending.status, pending.sha256 = "validating", None
    store.objects.pop((pending.bucket, pending.object_key))
    session.commit()
    report = integrity.check(session, store, broker, bucket=BUCKET)  # type: ignore[arg-type]
    assert report.clean, report.as_dict()
    assert command(["--delete-orphans", "--yes"]) == 0
    assert snapshot.object_key in store.keys()
