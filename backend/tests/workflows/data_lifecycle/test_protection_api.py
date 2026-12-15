"""Protected data: research data (migration 0014) and data the user protected.

Neither can be put in the trash or deleted, through one request or a bulk one; both can be
archived. The research protection cannot be changed through the API; the user's can.
"""

from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from tests.workflows.data_lifecycle.support import MemoryStore, counts, get_project, seed_tree

API = "/api/v1"


def act(client: TestClient, collection: str, ident: object, action: str, **body: Any) -> Any:
    return client.post(f"{API}/data/{collection}/{ident}/{action}", json=body or None)


def test_research_data_is_refused_the_trash_and_deletion_at_every_level(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    tree = seed_tree(session, store, name="Đề án", protection="research")
    before = counts(session)
    for collection, ident in (
        ("projects", tree.project_id),
        ("snapshots", tree.snapshot_ids[0]),
        ("scans", tree.scan_ids[0]),
    ):
        response = act(client, collection, ident, "trash")
        assert response.status_code == 409, response.text
        detail = response.json()["detail"]
        assert "Dự án «Đề án» chứa dữ liệu nghiên cứu được bảo vệ (thử nghiệm)" in detail
        assert "chỉ có thể lưu trữ" in detail
        purge = act(client, collection, ident, "purge", confirmation="Đề án")
        assert purge.status_code == 409
        assert "được bảo vệ" in purge.json()["detail"]
    impact = client.get(f"{API}/data/projects/{tree.project_id}/impact", params={"action": "trash"})
    body = impact.json()
    assert body["allowed"] == 0 and body["refused"] == 1
    assert [b["code"] for b in body["items"][0]["blockers"]] == ["protected"]
    assert counts(session) == before
    assert store.deleted == []
    # Archiving research data is allowed and reversible.
    assert act(client, "projects", tree.project_id, "archive").status_code == 200
    assert act(client, "projects", tree.project_id, "unarchive").status_code == 200


def test_the_research_protection_cannot_be_changed_through_the_api(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    tree = seed_tree(session, store, protection="research")
    url = f"{API}/projects/{tree.project_id}/protection"
    removed = client.put(url, json={"protection": None})
    assert removed.status_code == 409
    assert "không thể đổi hay bỏ qua API" in removed.json()["detail"]
    to_user = client.put(url, json={"protection": "user"})
    assert to_user.status_code == 409
    other = seed_tree(session, store, name="Người dùng", coordinate="npm:u@1.0.0")
    research = client.put(
        f"{API}/projects/{other.project_id}/protection", json={"protection": "research"}
    )
    assert research.status_code == 422
    project = get_project(session, tree.project_id)
    assert project is not None and project.protection == "research"


def test_a_user_protects_a_project_and_removes_the_protection(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    tree = seed_tree(session, store)
    url = f"{API}/projects/{tree.project_id}/protection"
    response = client.put(url, json={"protection": "user", "reason": "Kết quả gửi khách hàng"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["protection"], body["protection_reason"]) == ("user", "Kết quả gửi khách hàng")

    refused = act(client, "scans", tree.scan_ids[0], "trash")
    assert refused.status_code == 409
    assert refused.json()["detail"] == (
        "Dự án «Dự án thử» đang được bảo vệ: Kết quả gửi khách hàng. Bỏ bảo vệ trước khi chuyển "
        "vào Thùng rác hay xóa vĩnh viễn."
    )
    listed = client.get(f"{API}/projects").json()["items"][0]
    assert listed["protection"] == "user"
    scan = client.get(f"{API}/scans/{tree.scan_ids[0]}").json()
    assert scan["lifecycle"]["protection"] == "user"

    # Removing it is a decision: without an explicit confirmation nothing changes.
    for body in ({"protection": None}, {"protection": None, "confirm_removal": False}):
        unconfirmed = client.put(url, json=body)
        assert unconfirmed.status_code == 409, unconfirmed.text
        assert unconfirmed.json()["detail"] == (
            "Bỏ bảo vệ dự án «Dự án thử» cần xác nhận: sau đó dự án và mọi thứ trong nó có thể bị "
            "chuyển vào Thùng rác và xóa vĩnh viễn. Gửi lại với confirm_removal = true."
        )
    assert get_project(session, tree.project_id).protection == "user"  # type: ignore[union-attr]

    cleared = client.put(
        url, json={"protection": None, "reason": "ignored", "confirm_removal": True}
    )
    assert cleared.status_code == 200
    assert (cleared.json()["protection"], cleared.json()["protection_reason"]) == (None, None)
    assert act(client, "scans", tree.scan_ids[0], "trash").status_code == 200
    # Nothing to remove: no confirmation needed.
    assert client.put(url, json={"protection": None}).status_code == 200


def test_a_project_in_the_trash_cannot_be_protected(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    tree = seed_tree(session, store)
    assert act(client, "projects", tree.project_id, "trash").status_code == 200
    response = client.put(
        f"{API}/projects/{tree.project_id}/protection", json={"protection": "user"}
    )
    assert response.status_code == 409
    assert response.json()["detail"] == "Dự án đang ở Thùng rác; khôi phục trước khi bảo vệ."


def test_a_snapshot_trashed_before_its_project_was_protected_can_be_restored_not_deleted(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    tree = seed_tree(session, store, snapshots=2)
    first = tree.snapshot_ids[0]
    assert act(client, "snapshots", first, "trash").status_code == 200
    assert (
        client.put(
            f"{API}/projects/{tree.project_id}/protection", json={"protection": "user"}
        ).status_code
        == 200
    )
    purge = act(client, "snapshots", first, "purge", confirmation="npm:demo@1.0.0")
    assert purge.status_code == 409 and "được bảo vệ" in purge.json()["detail"]
    assert act(client, "snapshots", first, "restore").status_code == 200
