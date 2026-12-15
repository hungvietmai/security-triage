"""An upload a worker started just before its scan was cancelled, landing after the deletion.

The worker checks that it holds the scan before each upload, but the check and the upload are
not one step: an upload that passed the check can land after the scan was cancelled, trashed and
deleted permanently, under a folder no row names any more. The deletion of a scan a worker held
recently therefore records a second sweep of the folder, due after `STORAGE_RESWEEP_SECONDS`.
Until then the integrity check counts the folder as being removed (a note, not an orphan) and a
message the worker still holds as a worker stopping; afterwards the sweep removes what landed.
"""

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.scans.models import Scan
from app.features.storage.models import StorageDeletion
from app.workflows.data_lifecycle import integrity, outbox
from tests.workflows.data_lifecycle.support import BUCKET, MemoryQueue, MemoryStore, seed_tree

API = "/api/v1"


def _purge_project(client: TestClient, project_id: object, name: str) -> dict[str, object]:
    assert client.post(f"{API}/data/projects/{project_id}/trash").status_code == 200
    response = client.post(f"{API}/data/projects/{project_id}/purge", json={"confirmation": name})
    assert response.status_code == 200, response.text
    body: dict[str, object] = response.json()
    return body


def test_an_upload_landing_after_the_deletion_is_swept_away_later(
    client: TestClient, engine: Engine, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    tree = seed_tree(session, store, statuses=("cancelled",))
    scan_id = tree.scan_ids[0]
    cancelled = datetime.now(UTC) - timedelta(seconds=5)
    scan = session.get_one(Scan, scan_id)
    # A worker claimed it, and the user cancelled it seconds ago.
    scan.started_at, scan.finished_at = cancelled - timedelta(minutes=2), cancelled
    session.commit()
    broker.hold_scan(str(scan_id))  # the worker still runs its current tool

    _purge_project(client, tree.project_id, "Dự án thử")
    with Session(engine) as check:
        rows = list(check.scalars(select(StorageDeletion)))
    resweep = get_settings().storage_resweep_seconds
    assert [(row.key, row.kind) for row in rows] == [(f"scans/{scan_id}/", "prefix")]
    assert rows[0].not_before is not None
    due = rows[0].not_before.replace(tzinfo=rows[0].not_before.tzinfo or UTC)
    assert timedelta(seconds=resweep - 60) < due - datetime.now(UTC) <= timedelta(seconds=resweep)

    # The upload that passed its check before the cancel lands now.
    late = f"scans/{scan_id}/python/semgrep.sarif"
    store.put_object(Bucket=BUCKET, Key=late, Body=b"{}")
    with Session(engine) as check:
        report = integrity.check(check, store, broker, bucket=BUCKET)  # type: ignore[arg-type]
    assert report.clean, report.as_dict()
    notes = {item.code: item.items for item in report.notes}
    assert notes["held_messages_for_deleted_scans"] == [str(scan_id)]
    assert [item.split(" ")[0] for item in notes["scheduled_deletions"]] == [
        f"{BUCKET}/scans/{scan_id}/"
    ]

    # Not due yet: a drain leaves it; once due, it removes what landed.
    drained = outbox.drain(lambda: Session(engine), store)  # type: ignore[arg-type]
    assert drained.done == [] and late in store.keys()
    later = due + timedelta(seconds=1)
    drained = outbox.drain(lambda: Session(engine), store, now=later)  # type: ignore[arg-type]
    assert len(drained.done) == 1 and late not in store.keys()
    broker.hashes.clear()  # the worker stopped and acknowledged its message
    with Session(engine) as check:
        report = integrity.check(check, store, broker, bucket=BUCKET, now=later)  # type: ignore[arg-type]
    assert report.clean and report.notes == [], report.as_dict()


def test_a_scan_no_worker_held_recently_is_swept_once(
    client: TestClient, engine: Engine, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    tree = seed_tree(session, store, statuses=("completed", "cancelled", "failed"))
    for scan_id, started in zip(tree.scan_ids, (True, False, True), strict=True):
        scan = session.get_one(Scan, scan_id)
        if started:  # ended long before the deletion
            scan.started_at = datetime.now(UTC) - timedelta(days=2)
            scan.finished_at = datetime.now(UTC) - timedelta(days=1)
    session.commit()

    body = _purge_project(client, tree.project_id, "Dự án thử")

    assert body["pending_storage_deletions"] == 0
    with Session(engine) as check:
        assert list(check.scalars(select(StorageDeletion))) == []
