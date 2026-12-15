"""Selections: one preview and one request for several records, each with its own result."""

from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from tests.workflows.data_lifecycle.support import MemoryQueue, MemoryStore, counts, seed_tree

API = "/api/v1"


def items(*pairs: tuple[str, object]) -> list[dict[str, str]]:
    return [{"kind": kind, "id": str(ident)} for kind, ident in pairs]


def bulk(client: TestClient, action: str, selection: list[dict[str, str]], **extra: Any) -> Any:
    response = client.post(
        f"{API}/data/actions", json={"action": action, "items": selection, **extra}
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_a_mixed_selection_does_what_it_may_and_names_what_it_refused(
    client: TestClient, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    free = seed_tree(session, store, name="Tự do", coordinate="npm:a@1.0.0")
    research = seed_tree(
        session, store, name="Nghiên cứu", protection="research", coordinate="npm:b@1.0.0"
    )
    busy = seed_tree(
        session, store, name="Đang quét", statuses=("running",), coordinate="npm:c@1.0.0"
    )
    selection = items(
        ("project", free.project_id),
        ("project", research.project_id),
        ("project", busy.project_id),
        ("scan", "00000000-0000-0000-0000-000000000000"),
        ("project", free.project_id),  # repeated: counted once
    )
    preview = client.post(f"{API}/data/impact", json={"action": "trash", "items": selection}).json()
    assert (preview["allowed"], preview["refused"]) == (1, 3)
    assert preview["totals"]["projects"] == 1 and preview["totals"]["scans"] == 1
    assert [item["found"] for item in preview["items"]] == [True, True, True, False]

    result = bulk(client, "trash", selection)
    outcomes = [(r["label"], r["outcome"]) for r in result["results"]]
    assert outcomes == [
        ("Tự do", "done"),
        ("Nghiên cứu", "refused"),
        ("Đang quét", "refused"),
        (None, "not_found"),
    ]
    assert (result["done"], result["refused"]) == (1, 2)
    assert result["results"][1]["blockers"][0]["code"] == "protected"
    assert result["results"][2]["blockers"][0]["code"] == "active_scans"
    listed = client.get(f"{API}/projects", params={"state": "trashed"}).json()["items"]
    assert [item["name"] for item in listed] == ["Tự do"]


def test_a_selection_is_restored_and_deleted_with_one_confirmation(
    client: TestClient, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    first = seed_tree(session, store, name="Một", coordinate="npm:a@1.0.0")
    second = seed_tree(
        session, store, name="Hai", statuses=("completed", "failed"), coordinate="npm:b@1.0.0"
    )
    selection = items(("project", first.project_id), ("scan", second.scan_ids[1]))
    assert bulk(client, "trash", selection)["done"] == 2
    assert bulk(client, "restore", selection)["done"] == 2
    assert bulk(client, "trash", selection)["done"] == 2

    preview = client.post(f"{API}/data/impact", json={"action": "purge", "items": selection}).json()
    assert preview["confirmation_text"] == "xóa vĩnh viễn 2 mục"
    assert preview["totals"]["scans"] == 2 and preview["totals"]["projects"] == 1
    refused = bulk(client, "purge", selection, confirmation="xóa vĩnh viễn 3 mục")
    assert refused["done"] == 0 and refused["refused"] == 2
    assert refused["results"][0]["blockers"][-1]["code"] == "confirmation"
    assert counts(session)["projects"] == 2

    deleted = bulk(client, "purge", selection, confirmation=" xóa vĩnh viễn 2 mục ")
    assert deleted["done"] == 2
    assert counts(session)["projects"] == 1 and counts(session)["scans"] == 1


def test_a_selection_is_limited_and_validated(client: TestClient, store: MemoryStore) -> None:
    too_many = [{"kind": "scan", "id": "00000000-0000-0000-0000-000000000000"}] * 201
    assert (
        client.post(f"{API}/data/actions", json={"action": "trash", "items": too_many}).status_code
        == 422
    )
    assert (
        client.post(f"{API}/data/actions", json={"action": "trash", "items": []}).status_code == 422
    )
    finding = [{"kind": "finding", "id": "00000000-0000-0000-0000-000000000000"}]
    assert (
        client.post(f"{API}/data/actions", json={"action": "trash", "items": finding}).status_code
        == 422
    )
    unit = [{"kind": "unit", "id": "00000000-0000-0000-0000-000000000000"}]
    assert (
        client.post(f"{API}/data/impact", json={"action": "purge", "items": unit}).status_code
        == 422
    )
