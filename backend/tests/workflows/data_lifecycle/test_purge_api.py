"""Permanent deletion: only from the trash, only with the confirmation, and leaving nothing behind.

Rows go in one transaction with the record of every stored object that goes with them; the
objects are removed after the commit. A removal that fails stays recorded and is retried; a
database failure deletes nothing and records nothing.
"""

from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.features.storage.models import StorageDeletion
from app.workflows.data_lifecycle import outbox, service
from tests.workflows.data_lifecycle.support import (
    BUCKET,
    MemoryQueue,
    MemoryStore,
    counts,
    seed_tree,
)

API = "/api/v1"


def act(client: TestClient, collection: str, ident: object, action: str, **body: Any) -> Any:
    return client.post(f"{API}/data/{collection}/{ident}/{action}", json=body or None)


def impact(client: TestClient, collection: str, ident: object, action: str = "purge") -> Any:
    response = client.get(f"{API}/data/{collection}/{ident}/impact", params={"action": action})
    assert response.status_code == 200, response.text
    return response.json()


def test_a_project_is_deleted_with_everything_it_holds_and_nothing_else(
    client: TestClient, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    tree = seed_tree(session, store, snapshots=2, statuses=("completed", "cancelled"))
    other = seed_tree(session, store, name="Giữ lại", coordinate="npm:keep@1.0.0")
    broker.push_scan(str(tree.scan_ids[1]))  # a cancelled scan's message is still queued
    broker.push_scan(str(other.scan_ids[0]))
    kept_rows = counts(session)
    kept_keys = {key for key in store.keys() if str(other.scan_ids[0]) in key} | {
        session.get_one(SourceSnapshot, other.snapshot_ids[0]).object_key
    }

    assert act(client, "projects", tree.project_id, "trash").status_code == 200
    preview = impact(client, "projects", tree.project_id)
    assert preview["confirmation_text"] == "Dự án thử"
    totals = preview["totals"]
    assert totals["projects"] == 1 and totals["snapshots"] == 2 and totals["scans"] == 4
    assert totals["scans_by_status"]["completed"] == 2
    assert totals["scans_by_status"]["cancelled"] == 2
    assert (totals["units"], totals["assessments"], totals["dossiers"]) == (6, 6, 2)
    assert (totals["findings"], totals["tool_runs"], totals["reviews"]) == (6, 4, 2)
    assert (totals["sarif_files"], totals["artifact_files"], totals["archives"]) == (2, 4, 2)
    assert totals["archive_bytes"] == 200 and totals["shared_archives"] == 0

    wrong = act(client, "projects", tree.project_id, "purge", confirmation="dự án thử")
    assert wrong.status_code == 409
    assert (
        wrong.json()["detail"] == "Xác nhận không khớp: hãy gõ đúng «Dự án thử» để xóa vĩnh viễn."
    )
    assert counts(session) == kept_rows

    response = act(client, "projects", tree.project_id, "purge", confirmation="Dự án thử")
    assert response.status_code == 200, response.text
    assert response.json()["pending_storage_deletions"] == 0
    after = counts(session)
    for table in ("projects", "source_snapshots", "scans", "tool_runs", "findings"):
        assert after[table] < kept_rows[table]
    assert after == {
        "projects": 1,
        "source_snapshots": 1,
        "scans": 1,
        "tool_runs": 1,
        "findings": 3,
        "location_units": 3,
        "unit_findings": 3,
        "unit_assessments": 3,
        "unit_reviews": 1,
        "storage_deletions": 0,
    }
    assert store.keys() == kept_keys
    assert broker.queued_scans() == [str(other.scan_ids[0])]
    assert client.get(f"{API}/projects/{tree.project_id}").status_code == 404
    assert client.get(f"{API}/data/trash").json()["total"] == 0


def test_purge_is_only_for_records_in_the_trash(
    client: TestClient, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    tree = seed_tree(session, store)
    response = act(client, "scans", tree.scan_ids[0], "purge", confirmation="x")
    assert response.status_code == 409
    assert response.json()["detail"] == (
        "Chỉ xóa vĩnh viễn được mục đã ở Thùng rác; chuyển nó vào Thùng rác trước."
    )
    assert impact(client, "scans", tree.scan_ids[0])["confirmation_text"] is None


def test_a_scan_is_deleted_alone_and_its_snapshot_stays(
    client: TestClient, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    tree = seed_tree(session, store, statuses=("completed", "failed"))
    scan = str(tree.scan_ids[0])
    archive = session.get_one(SourceSnapshot, tree.snapshot_ids[0]).object_key
    assert act(client, "scans", scan, "trash").status_code == 200
    preview = impact(client, "scans", scan)
    assert preview["confirmation_text"] == f"lượt quét {scan[:8]}"
    assert preview["totals"]["archives"] == 0 and preview["totals"]["scans"] == 1
    response = act(client, "scans", scan, "purge", confirmation=f"lượt quét {scan[:8]}")
    assert response.status_code == 200, response.text
    assert not any(scan in key for key in store.keys())
    assert archive in store.keys()
    session.expire_all()
    assert session.get(Scan, tree.scan_ids[1]) is not None


def test_a_snapshot_inside_a_trashed_project_can_be_deleted_alone(
    client: TestClient, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    tree = seed_tree(session, store, snapshots=2)
    assert act(client, "projects", tree.project_id, "trash").status_code == 200
    first = tree.snapshot_ids[0]
    response = act(client, "snapshots", first, "purge", confirmation="npm:demo@1.0.0")
    assert response.status_code == 200, response.text
    session.expire_all()
    assert session.get(SourceSnapshot, first) is None
    assert session.get(SourceSnapshot, tree.snapshot_ids[1]) is not None


def test_an_archive_another_remaining_snapshot_uses_is_kept(
    client: TestClient, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    tree = seed_tree(session, store)
    other = seed_tree(session, store, name="Bản chung", coordinate="npm:shared@1.0.0")
    shared = session.get_one(SourceSnapshot, tree.snapshot_ids[0])
    copy = session.get_one(SourceSnapshot, other.snapshot_ids[0])
    store.objects.pop((copy.bucket, copy.object_key))
    copy.bucket, copy.object_key = shared.bucket, shared.object_key
    key = shared.object_key
    session.commit()

    assert act(client, "projects", tree.project_id, "trash").status_code == 200
    totals = impact(client, "projects", tree.project_id)["totals"]
    assert (totals["archives"], totals["shared_archives"], totals["archive_bytes"]) == (1, 1, 0)
    assert (
        act(client, "projects", tree.project_id, "purge", confirmation="Dự án thử").status_code
        == 200
    )
    assert key in store.keys()  # still named by the other project's snapshot

    assert act(client, "projects", other.project_id, "trash").status_code == 200
    totals = impact(client, "projects", other.project_id)["totals"]
    assert (totals["archives"], totals["shared_archives"]) == (1, 0)
    assert (
        act(client, "projects", other.project_id, "purge", confirmation="Bản chung").status_code
        == 200
    )
    assert store.keys() == set()


def test_a_failed_removal_stays_recorded_and_the_retry_cleans_up(
    client: TestClient, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    tree = seed_tree(session, store)
    assert act(client, "projects", tree.project_id, "trash").status_code == 200
    store.fail_deletes = True
    response = act(client, "projects", tree.project_id, "purge", confirmation="Dự án thử")
    assert response.status_code == 200, response.text
    assert response.json()["pending_storage_deletions"] == 2  # the scan folder and the archive
    session.expire_all()
    rows = session.scalars(select(StorageDeletion).order_by(StorageDeletion.kind)).all()
    assert [(row.kind, row.attempts) for row in rows] == [("object", 1), ("prefix", 1)]
    assert all("object store unavailable" in (row.last_error or "") for row in rows)
    assert counts(session)["projects"] == 0  # the rows are gone; only the record remains
    assert len(store.keys()) == 3  # archive, SARIF and log are still stored

    store.fail_deletes = False
    drained = outbox.drain(lambda: Session(session.get_bind()), store)  # type: ignore[arg-type]
    assert len(drained.done) == 2 and drained.removed_objects == 3
    assert store.keys() == set()
    assert counts(session)["storage_deletions"] == 0


def test_a_database_failure_deletes_nothing_and_removes_nothing(
    client: TestClient,
    session: Session,
    store: MemoryStore,
    broker: MemoryQueue,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tree = seed_tree(session, store)
    assert act(client, "projects", tree.project_id, "trash").status_code == 200
    before, keys = counts(session), store.keys()
    real = service.purge_rows

    def failing(*args: Any, **kwargs: Any) -> Any:
        real(*args, **kwargs)  # rows deleted and removals recorded in the transaction...
        raise RuntimeError("connection lost")  # ...which then fails before its commit

    monkeypatch.setattr(service, "purge_rows", failing)
    with TestClient(client.app, raise_server_exceptions=False) as failing_client:
        response = failing_client.post(
            f"{API}/data/projects/{tree.project_id}/purge", json={"confirmation": "Dự án thử"}
        )
    assert response.status_code == 500
    assert counts(session) == before
    assert store.keys() == keys and store.deleted == []


def test_a_queue_that_cannot_be_reached_does_not_stop_the_deletion(
    client: TestClient, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    tree = seed_tree(session, store, statuses=("cancelled",))
    broker.push_scan(str(tree.scan_ids[0]))
    broker.down = True
    assert act(client, "projects", tree.project_id, "trash").status_code == 200
    response = act(client, "projects", tree.project_id, "purge", confirmation="Dự án thử")
    assert response.status_code == 200
    assert counts(session)["projects"] == 0
    broker.down = False
    assert broker.queued_scans() == [str(tree.scan_ids[0])]  # left for the integrity check


def test_a_recorded_object_named_again_is_kept(session: Session, store: MemoryStore) -> None:
    tree = seed_tree(session, store)
    snapshot = session.get_one(SourceSnapshot, tree.snapshot_ids[0])
    session.add(
        StorageDeletion(bucket=snapshot.bucket, key=snapshot.object_key, kind="object", origin="t")
    )
    session.add(
        StorageDeletion(bucket=BUCKET, key=f"scans/{tree.scan_ids[0]}/", kind="prefix", origin="t")
    )
    session.add(StorageDeletion(bucket=BUCKET, key="scans/not-a-scan/", kind="prefix", origin="t"))
    session.commit()
    drained = outbox.drain(lambda: Session(session.get_bind()), store)  # type: ignore[arg-type]
    assert len(drained.kept) == 2 and len(drained.done) == 1
    assert snapshot.object_key in store.keys()
    assert any(str(tree.scan_ids[0]) in key for key in store.keys())
