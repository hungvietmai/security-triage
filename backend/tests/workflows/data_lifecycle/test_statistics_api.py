"""The numbers of Tổng quan, Cảnh báo, Dự án and Lượt quét agree before and after every change.

/overview, /units, /scans and /projects read the same visibility rule (data_lifecycle.visibility),
so archiving, trashing and restoring moves all of them together. In the `latest` scope, trashing
the newest scan of a snapshot and profile makes the previous one the counted result.
"""

from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from tests.workflows.data_lifecycle.support import UNITS, MemoryStore, seed_tree

API = "/api/v1"


def act(client: TestClient, collection: str, ident: object, action: str) -> None:
    response = client.post(f"{API}/data/{collection}/{ident}/{action}")
    assert response.status_code == 200, response.text


def numbers(client: TestClient, **params: Any) -> dict[str, Any]:
    """What each page shows, and the same figures recomputed from the lists."""
    overview = client.get(f"{API}/overview", params=params).json()
    units = client.get(f"{API}/units", params={**params, "limit": 100}).json()
    scans = client.get(f"{API}/scans", params={**params, "limit": 100}).json()
    projects = client.get(f"{API}/projects", params={**params, "limit": 100}).json()
    snapshots = sum(
        client.get(f"{API}/projects/{p['id']}/snapshots", params=params).json()["total"]
        for p in projects["items"]
    )
    listed_scans = {item["scan"]["id"] for item in units["items"]}
    assert overview["units"]["units"] == units["total"]
    assert overview["scans"]["total"] == scans["total"]
    assert overview["projects"] == projects["total"]
    assert overview["snapshots"] == snapshots
    assert overview["result_scans"] == len(listed_scans)
    reviewed = sum(1 for item in units["items"] if item["current_verdict"] is not None)
    assert overview["verdicts"]["reviewed"] == reviewed
    return {
        "projects": overview["projects"],
        "snapshots": overview["snapshots"],
        "scans": overview["scans"]["total"],
        "units": overview["units"]["units"],
        "reviewed": overview["verdicts"]["reviewed"],
        "result_scans": sorted(listed_scans),
    }


def test_every_page_moves_together_on_trash_archive_and_restore(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    first = seed_tree(session, store, name="A", statuses=("completed", "completed"))
    second = seed_tree(session, store, name="B", coordinate="npm:b@1.0.0", minutes=60)
    older, newer = (str(i) for i in first.scan_ids)
    start = numbers(client)
    assert start == {
        "projects": 2,
        "snapshots": 2,
        "scans": 3,
        "units": 2 * len(UNITS),
        "reviewed": 2,
        "result_scans": sorted([newer, str(second.scan_ids[0])]),
    }

    act(client, "scans", newer, "trash")
    promoted = numbers(client)
    assert promoted["scans"] == 2 and promoted["units"] == start["units"]
    assert promoted["result_scans"] == sorted([older, str(second.scan_ids[0])])

    act(client, "projects", second.project_id, "trash")
    assert numbers(client) == {
        "projects": 1,
        "snapshots": 1,
        "scans": 1,
        "units": len(UNITS),
        "reviewed": 1,
        "result_scans": [older],
    }

    act(client, "projects", first.project_id, "archive")
    empty = numbers(client)
    assert (empty["projects"], empty["scans"], empty["units"], empty["reviewed"]) == (0, 0, 0, 0)
    included = numbers(client, include_archived=True)
    assert (included["projects"], included["scans"], included["result_scans"]) == (1, 1, [older])
    # The project's own page counts what it holds whatever the project's state.
    own = client.get(f"{API}/overview", params={"project_id": str(first.project_id)}).json()
    assert own["projects"] == 1 and own["units"]["units"] == len(UNITS)

    act(client, "projects", first.project_id, "unarchive")
    act(client, "projects", second.project_id, "restore")
    act(client, "scans", newer, "restore")
    assert numbers(client) == start
    assert numbers(client, scope="all")["units"] == 3 * len(UNITS)


def test_profiles_and_snapshot_counts_follow_the_states(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    tree = seed_tree(session, store, statuses=("completed", "failed"))
    assert client.get(f"{API}/scan-profiles").json() == ["command-injection-v0.5"]
    act(client, "scans", tree.scan_ids[0], "archive")
    items = client.get(f"{API}/projects/{tree.project_id}/snapshots").json()["items"]
    assert items[0]["scan_count"] == 1 and items[0]["latest_scan"]["status"] == "failed"
    act(client, "projects", tree.project_id, "trash")
    assert client.get(f"{API}/scan-profiles").json() == []
    assert client.get(
        f"{API}/scan-profiles", params={"project_id": str(tree.project_id)}
    ).json() == ["command-injection-v0.5"]
