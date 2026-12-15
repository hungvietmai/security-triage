"""Selections: one preview and one request for several records, each with its own result."""

import hashlib
from datetime import UTC, datetime
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.features.projects.models import Project
from app.features.scans.models import Scan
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


def digest(*pairs: tuple[str, object]) -> str:
    """The short digest the confirmation of a selection carries: its allowed records, sorted."""
    names = sorted(f"{kind}:{ident}" for kind, ident in pairs)
    return hashlib.sha256("\n".join(names).encode()).hexdigest()[:6]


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
    allowed = digest(("project", first.project_id), ("scan", second.scan_ids[1]))
    expected = f"xóa vĩnh viễn 2 mục #{allowed}"
    assert preview["confirmation_text"] == expected
    assert preview["totals"]["scans"] == 2 and preview["totals"]["projects"] == 1
    for wrong in ("xóa vĩnh viễn 2 mục", "xóa vĩnh viễn 2 mục #000000", "Một"):
        response = client.post(
            f"{API}/data/actions",
            json={"action": "purge", "items": selection, "confirmation": wrong},
        )
        assert response.status_code == 409, response.text
    assert counts(session)["projects"] == 2

    deleted = bulk(client, "purge", selection, confirmation=f" {expected} ")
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


def test_a_deletion_is_refused_when_the_selection_it_reaches_changed_since_the_preview(
    client: TestClient, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    """The preview of {A, B, C} allows A and B (C still has a running scan). Before the deletion
    B is restored and C's scan ends: two records are allowed again, but not the two the user
    saw. The confirmation names the set, so nothing is deleted and the answer says to look
    again; a new preview gives the new text."""
    a = seed_tree(session, store, name="A", coordinate="npm:a@1.0.0")
    b = seed_tree(session, store, name="B", coordinate="npm:b@1.0.0")
    c = seed_tree(session, store, name="C", statuses=("completed",), coordinate="npm:c@1.0.0")
    selection = items(
        ("project", a.project_id), ("project", b.project_id), ("project", c.project_id)
    )
    assert bulk(client, "trash", selection)["done"] == 3
    running = session.get_one(Scan, c.scan_ids[0])
    running.status, running.started_at = "running", datetime.now(UTC)
    session.commit()
    preview = client.post(f"{API}/data/impact", json={"action": "purge", "items": selection}).json()
    seen = preview["confirmation_text"]
    assert (
        seen
        == f"xóa vĩnh viễn 2 mục #{digest(('project', a.project_id), ('project', b.project_id))}"
    )

    session.get_one(Project, b.project_id).trashed_at = None  # restored meanwhile
    running.status, running.finished_at = "cancelled", datetime.now(UTC)
    session.commit()
    response = client.post(
        f"{API}/data/actions", json={"action": "purge", "items": selection, "confirmation": seen}
    )

    assert response.status_code == 409, response.text
    assert "Phạm vi xóa đã thay đổi" in response.json()["detail"]
    assert counts(session)["projects"] == 3 and store.deleted == []
    again = client.post(f"{API}/data/impact", json={"action": "purge", "items": selection}).json()
    assert again["confirmation_text"] == (
        f"xóa vĩnh viễn 2 mục #{digest(('project', a.project_id), ('project', c.project_id))}"
    )


def test_one_record_is_still_confirmed_by_its_name(
    client: TestClient, session: Session, store: MemoryStore, broker: MemoryQueue
) -> None:
    tree = seed_tree(session, store, name="Một mình")
    selection = items(("project", tree.project_id))
    assert bulk(client, "trash", selection)["done"] == 1
    preview = client.post(f"{API}/data/impact", json={"action": "purge", "items": selection}).json()
    assert preview["confirmation_text"] == "Một mình"
    refused = bulk(client, "purge", selection, confirmation="một mình")
    assert refused["refused"] == 1
    assert refused["results"][0]["blockers"][-1]["code"] == "confirmation"
    assert bulk(client, "purge", selection, confirmation="Một mình")["done"] == 1
