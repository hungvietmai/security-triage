"""Deleting while a scan runs: refused, with the scans named, until they are cancelled.

A queued or running scan still has a worker (or a queue message) that will write its result, so
nothing that holds it may go to the trash or be deleted. Cancelling it ends the scan; its worker's
late writes are refused by the scan's claim (app.workflows.scans.lifecycle).
"""

from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.features.scans.models import Scan
from app.workflows.scans import task as scan_task
from tests.workflows.data_lifecycle.support import MemoryQueue, MemoryStore, counts, seed_tree

API = "/api/v1"


def act(client: TestClient, collection: str, ident: object, action: str, **body: Any) -> Any:
    return client.post(f"{API}/data/{collection}/{ident}/{action}", json=body or None)


def test_trash_waits_until_queued_and_running_scans_are_cancelled(
    client: TestClient, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    tree = seed_tree(session, store, statuses=("completed", "queued", "running"))
    queued, running = str(tree.scan_ids[1]), str(tree.scan_ids[2])
    for collection, ident in (
        ("projects", tree.project_id),
        ("snapshots", tree.snapshot_ids[0]),
        ("scans", running),
    ):
        response = act(client, collection, ident, "trash")
        assert response.status_code == 409, response.text
        assert "đang chờ hoặc đang chạy" in response.json()["detail"]
        assert "Hủy các lượt quét này trước." in response.json()["detail"]
    preview = client.get(
        f"{API}/data/projects/{tree.project_id}/impact", params={"action": "trash"}
    ).json()
    blocker = preview["items"][0]["blockers"][0]
    assert blocker["code"] == "active_scans"
    assert sorted(blocker["scan_ids"]) == sorted([queued, running])
    assert preview["items"][0]["counts"]["scans_by_status"]["running"] == 1
    # A finished scan of the same snapshot can go on its own.
    assert act(client, "scans", tree.scan_ids[0], "trash").status_code == 200

    for scan in (queued, running):
        assert client.post(f"{API}/scans/{scan}/cancel").status_code == 200
    assert act(client, "projects", tree.project_id, "trash").status_code == 200


def test_purge_rechecks_scans_in_the_trash_that_run_again(
    client: TestClient, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    tree = seed_tree(session, store, statuses=("failed",))
    assert act(client, "projects", tree.project_id, "trash").status_code == 200
    # A worker that still held the scan's message claims it (written straight to the row).
    scan = session.get_one(Scan, tree.scan_ids[0])
    scan.status = "running"
    session.commit()
    before = counts(session)
    response = act(client, "projects", tree.project_id, "purge", confirmation="Dự án thử")
    assert response.status_code == 409
    assert str(tree.scan_ids[0])[:8] in response.json()["detail"]
    assert counts(session) == before


def test_a_scan_queued_while_its_project_is_trashed_is_refused_or_blocks_the_trash(
    client: TestClient,
    session: Session,
    store: MemoryStore,
    broker: MemoryQueue,
    monkeypatch: Any,
) -> None:
    """Both requests lock the project row, so whichever comes second sees the other's result."""
    sent: list[str] = []
    monkeypatch.setattr(scan_task.run_scan, "delay", sent.append)
    tree = seed_tree(session, store)
    created = client.post(
        f"{API}/projects/{tree.project_id}/scans",
        json={"source": {"kind": "snapshot", "snapshot_id": str(tree.snapshot_ids[0])}},
    )
    assert created.status_code == 202
    trashed = act(client, "projects", tree.project_id, "trash")
    assert trashed.status_code == 409
    assert trashed.json()["detail"].startswith("Còn 1 lượt quét đang chờ hoặc đang chạy")


def test_protected_data_never_asks_to_cancel_its_scans(
    client: TestClient, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    """Cancelling would not let protected data go to the trash: its running scans are not named
    as a blocker, so nothing offers to cancel them, at any level and in a selection."""
    for protection, name in (("research", "Đề án"), ("user", "Của tôi")):
        tree = seed_tree(
            session,
            store,
            name=name,
            protection=protection,
            statuses=("completed", "running"),
            coordinate=f"npm:{protection}@1.0.0",
        )
        for collection, ident in (
            ("projects", tree.project_id),
            ("snapshots", tree.snapshot_ids[0]),
            ("scans", tree.scan_ids[1]),
        ):
            for action in ("trash", "purge"):
                body = client.get(
                    f"{API}/data/{collection}/{ident}/impact", params={"action": action}
                ).json()
                codes = [b["code"] for b in body["items"][0]["blockers"]]
                assert "protected" in codes and "active_scans" not in codes, (collection, codes)
            response = act(client, collection, ident, "trash")
            assert response.status_code == 409
            assert "đang chờ hoặc đang chạy" not in response.json()["detail"]
        assert session.get_one(Scan, tree.scan_ids[1]).status == "running"
