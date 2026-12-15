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


def by_profile(client: TestClient, **params: Any) -> dict[str, dict[str, Any]]:
    """`/overview`'s per-profile rows, each checked against the overview, units and scans lists
    filtered to that profile, and summed against the unfiltered overview."""
    overview = client.get(f"{API}/overview", params=params).json()
    rows = {row["profile"]: row for row in overview["by_profile"]}
    assert sum(row["scans"]["total"] for row in rows.values()) == overview["scans"]["total"]
    assert sum(row["units"]["units"] for row in rows.values()) == overview["units"]["units"]
    assert sum(row["result_scans"] for row in rows.values()) == overview["result_scans"]
    if rows:
        # The set of every listed profile (the repeated `profile` form) counts what the
        # unfiltered overview counts, with the same states left out.
        names = sorted(name for name in rows if name is not None)
        both = client.get(f"{API}/overview", params={**params, "profile": names}).json()
        assert both["profiles"] == names
        for key in ("scans", "result_scans", "units", "verdicts"):
            assert both[key] == overview[key], key
        units = client.get(f"{API}/units", params={**params, "profile": names, "limit": 1}).json()
        assert units["total"] == overview["units"]["units"]
    for name, row in rows.items():
        filtered = client.get(f"{API}/overview", params={**params, "profile": name}).json()
        for key in ("scans", "result_scans", "snapshots_with_result", "units", "verdicts"):
            assert filtered[key] == row[key], (name, key)
        units = client.get(f"{API}/units", params={**params, "profile": name, "limit": 1}).json()
        assert units["total"] == row["units"]["units"]
        scans = client.get(f"{API}/scans", params={**params, "profile": name, "limit": 1}).json()
        assert scans["total"] == row["scans"]["total"]
    return {
        name: {
            "scans": row["scans"]["total"],
            "results": row["result_scans"],
            "units": row["units"]["units"],
            "reviewed": row["verdicts"]["reviewed"],
        }
        for name, row in rows.items()
    }


def test_per_profile_statistics_follow_trash_archive_and_restore(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    standard = seed_tree(
        session, store, name="Chuẩn", statuses=("completed", "failed"), profile="minimal-v0.3"
    )
    research = seed_tree(
        session,
        store,
        name="Nghiên cứu",
        coordinate="npm:r@1.0.0",
        statuses=("completed", "completed"),
        profile="minimal-v0.2",
        protection="research",
    )
    start = by_profile(client)
    assert start == {
        "minimal-v0.2": {"scans": 2, "results": 1, "units": len(UNITS), "reviewed": 1},
        "minimal-v0.3": {"scans": 2, "results": 1, "units": len(UNITS), "reviewed": 1},
    }

    act(client, "projects", research.project_id, "archive")  # allowed for research data
    assert by_profile(client) == {"minimal-v0.3": start["minimal-v0.3"]}
    assert by_profile(client, include_archived=True) == start
    act(client, "scans", standard.scan_ids[0], "trash")
    assert by_profile(client) == {
        "minimal-v0.3": {"scans": 1, "results": 0, "units": 0, "reviewed": 0}
    }
    act(client, "projects", standard.project_id, "trash")
    assert by_profile(client) == {}
    overview = client.get(f"{API}/overview").json()
    assert (overview["projects"], overview["scans"]["total"], overview["units"]["units"]) == (
        0,
        0,
        0,
    )

    act(client, "projects", standard.project_id, "restore")
    act(client, "scans", standard.scan_ids[0], "restore")
    act(client, "projects", research.project_id, "unarchive")
    assert by_profile(client) == start


def test_a_profile_only_trashed_or_archived_scans_ran_is_unknown_to_the_filters(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    """Registered profiles are always known; a retired one only through a scan that is shown."""
    tree = seed_tree(session, store, profile="retired-v0.1")
    url = f"{API}/overview"
    assert client.get(url, params={"profile": "retired-v0.1"}).status_code == 200
    act(client, "projects", tree.project_id, "archive")
    assert client.get(url, params={"profile": "retired-v0.1"}).status_code == 404
    response = client.get(url, params={"profile": "retired-v0.1", "include_archived": True})
    assert response.status_code == 200 and response.json()["result_scans"] == 1
    act(client, "projects", tree.project_id, "unarchive")
    act(client, "projects", tree.project_id, "trash")
    assert client.get(f"{API}/units", params={"profile": "retired-v0.1"}).status_code == 404
    act(client, "projects", tree.project_id, "restore")
    assert client.get(f"{API}/units", params={"profile": "retired-v0.1"}).json()["total"] == 3


def test_the_page_of_an_archived_or_trashed_project_knows_the_profiles_its_scans_ran(
    client: TestClient, session: Session, store: MemoryStore
) -> None:
    """Scoped to one project, a profile is known as `/scan-profiles?project_id=` lists it: from
    that project's scans whatever the project's own state, and only from them."""
    tree = seed_tree(session, store, profile="retired-v0.1")
    other = seed_tree(session, store, name="Khác", coordinate="npm:o@1.0.0", profile="other-v0.1")
    for state, back in (("archive", "unarchive"), ("trash", "restore")):
        act(client, "projects", tree.project_id, state)
        scoped = {"project_id": str(tree.project_id), "profile": "retired-v0.1"}
        listed = client.get(f"{API}/scan-profiles", params={"project_id": str(tree.project_id)})
        assert listed.json() == ["retired-v0.1"]
        overview = client.get(f"{API}/overview", params=scoped)
        assert overview.status_code == 200, overview.text
        assert overview.json()["result_scans"] == 1
        units = client.get(f"{API}/units", params={**scoped, "limit": 100})
        assert units.status_code == 200 and units.json()["total"] == 3
        # Unscoped, the project's state still hides the profile.
        assert client.get(f"{API}/overview", params={"profile": "retired-v0.1"}).status_code == 404
        act(client, "projects", tree.project_id, back)
    # A profile only another project ran is not one of this project's.
    response = client.get(
        f"{API}/overview", params={"project_id": str(tree.project_id), "profile": "other-v0.1"}
    )
    assert response.status_code == 404
    assert other.project_id != tree.project_id
