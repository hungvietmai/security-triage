"""Archive, trash and restore of projects, snapshots and scans over HTTP.

The state is written on the record acted on only; what it holds is hidden with it and comes back
with it, while what the user had put away on its own stays put away.
"""

import uuid
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.features.scans.models import Scan
from app.workflows.scans import task as scan_task
from tests.workflows.data_lifecycle.support import MemoryStore, seed_tree

API = "/api/v1"


def act(client: TestClient, collection: str, ident: object, action: str, **body: Any) -> Any:
    return client.post(f"{API}/data/{collection}/{ident}/{action}", json=body or None)


def project_ids(client: TestClient, **params: Any) -> set[str]:
    response = client.get(f"{API}/projects", params={"limit": 100, **params})
    assert response.status_code == 200, response.text
    return {item["id"] for item in response.json()["items"]}


def scan_ids(client: TestClient, **params: Any) -> set[str]:
    response = client.get(f"{API}/scans", params={"limit": 100, **params})
    assert response.status_code == 200, response.text
    return {item["id"] for item in response.json()["items"]}


def snapshot_ids(client: TestClient, project_id: object, **params: Any) -> set[str]:
    response = client.get(f"{API}/projects/{project_id}/snapshots", params=params)
    assert response.status_code == 200, response.text
    return {item["id"] for item in response.json()["items"]}


def trash(client: TestClient) -> list[dict[str, Any]]:
    response = client.get(f"{API}/data/trash")
    assert response.status_code == 200, response.text
    return list(response.json()["items"])


def test_trashing_a_project_hides_it_and_everything_in_it_until_restored(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    tree = seed_tree(session, store, snapshots=2, statuses=("completed", "failed"))
    other = seed_tree(session, store, name="Khác", coordinate="npm:other@1.0.0")
    project = str(tree.project_id)

    response = act(client, "projects", project, "trash")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["done"] == 1 and body["results"][0]["outcome"] == "done"

    assert project_ids(client) == {str(other.project_id)}
    assert project_ids(client, include_archived=True) == {str(other.project_id)}
    assert project_ids(client, state="trashed") == {project}
    assert scan_ids(client) == {str(i) for i in other.scan_ids}
    assert scan_ids(client, include_archived=True) == {str(i) for i in other.scan_ids}
    listed = trash(client)
    assert [(item["kind"], item["id"]) for item in listed] == [("project", project)]
    assert listed[0]["snapshots"] == 2 and listed[0]["scans"] == 4
    # The project page still opens and says where the project is.
    detail = client.get(f"{API}/projects/{project}").json()
    assert detail["trashed_at"] is not None
    scan = client.get(f"{API}/scans/{tree.scan_ids[0]}").json()
    assert scan["lifecycle"]["state"] == "trashed" and scan["lifecycle"]["held_by"] == "project"
    assert scan["lifecycle"]["trashed_at"] is None  # the scan itself was never trashed

    assert act(client, "projects", project, "restore").status_code == 200
    assert project_ids(client) == {project, str(other.project_id)}
    assert scan_ids(client) == {str(i) for i in tree.scan_ids + other.scan_ids}
    assert trash(client) == []


def test_restoring_a_project_brings_back_exactly_what_went_with_it(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    tree = seed_tree(session, store, statuses=("completed", "failed", "cancelled"))
    alone = str(tree.scan_ids[1])
    assert act(client, "scans", alone, "trash").status_code == 200
    assert act(client, "projects", tree.project_id, "trash").status_code == 200

    kinds = {(item["kind"], item["id"]): item["inside_trash"] for item in trash(client)}
    assert kinds == {("project", str(tree.project_id)): False, ("scan", alone): True}
    # The scan inside the trashed project cannot come back before its project.
    refused = act(client, "scans", alone, "restore")
    assert refused.status_code == 409
    assert "Dự án chứa mục này đang ở Thùng rác" in refused.json()["detail"]

    assert act(client, "projects", tree.project_id, "restore").status_code == 200
    assert scan_ids(client) == {str(tree.scan_ids[0]), str(tree.scan_ids[2])}
    assert [(item["kind"], item["id"]) for item in trash(client)] == [("scan", alone)]
    assert act(client, "scans", alone, "restore").status_code == 200
    assert scan_ids(client) == {str(i) for i in tree.scan_ids}


def test_a_trashed_snapshot_hides_its_scans_and_comes_back_with_them(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    tree = seed_tree(session, store, snapshots=2)
    first, second = tree.snapshot_ids
    assert act(client, "snapshots", first, "trash").status_code == 200

    assert snapshot_ids(client, tree.project_id) == {str(second)}
    assert scan_ids(client) == {str(tree.scan_ids[1])}
    assert scan_ids(client, project_id=str(tree.project_id)) == {str(tree.scan_ids[1])}
    item = trash(client)[0]
    assert (item["kind"], item["id"], item["scans"]) == ("snapshot", str(first), 1)
    assert item["label"] == "npm:demo@1.0.0" and item["project_name"] == "Dự án thử"

    assert act(client, "snapshots", first, "restore").status_code == 200
    assert snapshot_ids(client, tree.project_id) == {str(first), str(second)}
    assert scan_ids(client) == {str(i) for i in tree.scan_ids}


def test_archive_hides_from_default_lists_and_include_archived_shows_it(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    tree = seed_tree(session, store, protection="research")
    project = str(tree.project_id)

    response = act(client, "projects", project, "archive")
    assert response.status_code == 200, response.text  # allowed for protected data
    assert project_ids(client) == set()
    assert project_ids(client, include_archived=True) == {project}
    assert project_ids(client, state="archived") == {project}
    assert project_ids(client, state="trashed") == set()
    assert scan_ids(client) == set()
    listed = client.get(f"{API}/scans", params={"include_archived": True}).json()["items"]
    assert [item["lifecycle"]["state"] for item in listed] == ["archived"]
    assert listed[0]["lifecycle"]["held_by"] == "project"
    assert listed[0]["lifecycle"]["protection"] == "research"
    # A list asked for the project itself shows what it holds.
    assert scan_ids(client, project_id=project) == {str(tree.scan_ids[0])}
    assert snapshot_ids(client, project) == {str(tree.snapshot_ids[0])}

    again = act(client, "projects", project, "archive").json()
    assert again["results"][0]["outcome"] == "unchanged"
    assert act(client, "projects", project, "unarchive").status_code == 200
    assert project_ids(client) == {project}


def test_an_archived_scan_or_snapshot_is_hidden_inside_its_project(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    tree = seed_tree(session, store, snapshots=2)
    assert act(client, "scans", tree.scan_ids[0], "archive").status_code == 200
    assert act(client, "snapshots", tree.snapshot_ids[1], "archive").status_code == 200

    assert scan_ids(client, project_id=str(tree.project_id)) == set()
    assert scan_ids(client, project_id=str(tree.project_id), include_archived=True) == {
        str(i) for i in tree.scan_ids
    }
    assert snapshot_ids(client, tree.project_id) == {str(tree.snapshot_ids[0])}
    items = client.get(
        f"{API}/projects/{tree.project_id}/snapshots", params={"include_archived": True}
    ).json()["items"]
    states = {item["id"]: (item["lifecycle"]["state"], item["scan_count"]) for item in items}
    # The archived scan is not counted on its snapshot unless archived records are included.
    assert states == {
        str(tree.snapshot_ids[0]): ("active", 1),
        str(tree.snapshot_ids[1]): ("archived", 1),
    }


def test_archive_and_unarchive_are_refused_in_the_trash(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    tree = seed_tree(session, store)
    assert act(client, "projects", tree.project_id, "trash").status_code == 200
    refused = act(client, "projects", tree.project_id, "archive")
    assert refused.status_code == 409
    assert refused.json()["detail"] == "Mục này đang ở Thùng rác; khôi phục nó trước."
    inside = act(client, "scans", tree.scan_ids[0], "unarchive")
    assert inside.status_code == 409 and "Dự án chứa mục này" in inside.json()["detail"]
    # Trashing it again changes nothing; restoring something not in the trash neither.
    assert act(client, "projects", tree.project_id, "trash").json()["results"][0]["outcome"] == (
        "unchanged"
    )
    assert act(client, "projects", tree.project_id, "restore").status_code == 200
    assert act(client, "projects", tree.project_id, "restore").json()["results"][0]["outcome"] == (
        "unchanged"
    )


def test_nothing_new_is_added_to_a_record_put_away(
    client: TestClient, session: Session, store: MemoryStore, monkeypatch: Any
) -> None:
    sent: list[str] = []
    monkeypatch.setattr(scan_task.run_scan, "delay", sent.append)
    tree = seed_tree(session, store, statuses=("completed", "failed"))
    project = str(tree.project_id)
    completed, failed = (str(i) for i in tree.scan_ids)
    snapshot = {"kind": "snapshot", "snapshot_id": str(tree.snapshot_ids[0])}
    named = {"kind": "npm", "package": "demo", "version": "1.0.0"}

    assert act(client, "snapshots", tree.snapshot_ids[0], "archive").status_code == 200
    for source in (snapshot, named):  # the coordinate names the same, archived snapshot
        response = client.post(f"{API}/projects/{project}/scans", json={"source": source})
        assert response.status_code == 409
        assert "đang được lưu trữ" in response.json()["detail"]
    assert act(client, "snapshots", tree.snapshot_ids[0], "unarchive").status_code == 200

    assert act(client, "projects", project, "archive").status_code == 200
    response = client.post(f"{API}/projects/{project}/scans", json={"source": snapshot})
    assert response.status_code == 409 and "Dự án đang được lưu trữ" in response.json()["detail"]
    assert act(client, "projects", project, "unarchive").status_code == 200

    assert act(client, "projects", project, "trash").status_code == 200
    response = client.post(f"{API}/projects/{project}/scans", json={"source": named})
    assert response.status_code == 409 and "Thùng rác" in response.json()["detail"]
    assert client.post(f"{API}/scans/{failed}/retry").status_code == 409
    unit = client.get(f"{API}/scans/{completed}/units").json()["items"][0]["id"]
    review = client.post(
        f"{API}/scans/{completed}/units/{unit}/reviews", json={"verdict": "uncertain"}
    )
    assert review.status_code == 409
    upload = client.post(
        f"{API}/projects/{project}/snapshots",
        files={"file": ("a.zip", b"PK\x05\x06" + b"\x00" * 18, "application/zip")},
    )
    assert upload.status_code == 409
    assert sent == []
    session.expire_all()
    assert session.query(Scan).count() == 2


def test_a_scan_in_the_trash_cannot_be_retried_but_its_project_can_scan(
    client: TestClient, session: Session, store: MemoryStore, monkeypatch: Any
) -> None:
    sent: list[str] = []
    monkeypatch.setattr(scan_task.run_scan, "delay", sent.append)
    tree = seed_tree(session, store, statuses=("failed",))
    failed = str(tree.scan_ids[0])
    assert act(client, "scans", failed, "trash").status_code == 200
    response = client.post(f"{API}/scans/{failed}/retry")
    assert response.status_code == 409
    assert response.json()["detail"] == "Lượt quét này đang ở Thùng rác; khôi phục nó trước."
    created = client.post(
        f"{API}/projects/{tree.project_id}/scans",
        json={"source": {"kind": "snapshot", "snapshot_id": str(tree.snapshot_ids[0])}},
    )
    assert created.status_code == 202 and len(sent) == 1


def test_an_archived_scan_is_not_retried_until_unarchived(
    client: TestClient, session: Session, store: MemoryStore, monkeypatch: Any
) -> None:
    sent: list[str] = []
    monkeypatch.setattr(scan_task.run_scan, "delay", sent.append)
    tree = seed_tree(session, store, statuses=("interrupted",))
    scan = str(tree.scan_ids[0])
    assert act(client, "scans", scan, "archive").status_code == 200
    refused = client.post(f"{API}/scans/{scan}/retry")
    assert refused.status_code == 409
    assert refused.json()["detail"] == (
        "Lượt quét này đang được lưu trữ; bỏ lưu trữ trước khi quét lại."
    )
    assert act(client, "scans", scan, "unarchive").status_code == 200
    assert client.post(f"{API}/scans/{scan}/retry").status_code == 202 and len(sent) == 1


def test_unknown_records_answer_404(client: TestClient, store: MemoryStore) -> None:
    ident = uuid.uuid4()
    for collection in ("projects", "snapshots", "scans"):
        response = act(client, collection, ident, "trash")
        assert response.status_code == 404
        assert response.json() == {"detail": "Không tìm thấy mục này"}
        impact = client.get(f"{API}/data/{collection}/{ident}/impact", params={"action": "purge"})
        assert impact.status_code == 404
    assert act(client, "units", ident, "trash").status_code == 422


def bulk(client: TestClient, action: str, *pairs: tuple[str, object]) -> Any:
    response = client.post(
        f"{API}/data/actions",
        json={"action": action, "items": [{"kind": k, "id": str(i)} for k, i in pairs]},
    )
    assert response.status_code == 200, response.text
    return response.json()


def trashed_at(session: Session, model: type[Any], ident: object) -> Any:
    session.expire_all()
    return session.get_one(model, ident).trashed_at


def test_what_goes_to_the_trash_with_its_project_comes_back_with_the_project(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    """Trashing a project and a scan inside it in one action is trashing the project: the scan
    gets no state of its own, so restoring the project alone brings it back."""
    from app.features.sources.models import SourceSnapshot

    tree = seed_tree(session, store, statuses=("completed", "failed"))
    inner = tree.scan_ids[1]
    result = bulk(
        client,
        "trash",
        ("scan", inner),
        ("snapshot", tree.snapshot_ids[0]),
        ("project", tree.project_id),
    )
    assert result["done"] == 3
    details = {item["kind"]: item["detail"] for item in result["results"]}
    assert details["project"] is None
    assert "cùng dự án chứa nó" in details["scan"] and "cùng dự án chứa nó" in details["snapshot"]
    assert trashed_at(session, Scan, inner) is None
    assert trashed_at(session, SourceSnapshot, tree.snapshot_ids[0]) is None
    trash = client.get(f"{API}/data/trash").json()
    assert [(item["kind"], item["label"]) for item in trash["items"]] == [("project", "Dự án thử")]

    assert act(client, "projects", tree.project_id, "restore").status_code == 200
    assert {str(inner), str(tree.scan_ids[0])} <= scan_ids(client)
    assert client.get(f"{API}/data/trash").json()["total"] == 0


def test_a_project_and_what_was_trashed_inside_it_are_restored_in_one_action(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    """The scan went to the trash on its own, then its project. Restoring both in one action
    restores the project first, then the scan: nothing is refused for "its project is in the
    trash", in the preview or in the action."""
    tree = seed_tree(session, store, statuses=("completed", "failed"))
    inner = tree.scan_ids[1]
    assert act(client, "scans", inner, "trash").status_code == 200
    assert act(client, "projects", tree.project_id, "trash").status_code == 200
    selection = [("scan", inner), ("project", tree.project_id)]  # the scan first

    preview = client.post(
        f"{API}/data/impact",
        json={"action": "restore", "items": [{"kind": k, "id": str(i)} for k, i in selection]},
    ).json()
    assert (preview["allowed"], preview["refused"]) == (2, 0), preview
    result = bulk(client, "restore", *selection)

    assert [(item["kind"], item["outcome"]) for item in result["results"]] == [
        ("scan", "done"),
        ("project", "done"),
    ]
    assert trashed_at(session, Scan, inner) is None
    assert {str(inner), str(tree.scan_ids[0])} <= scan_ids(client)
