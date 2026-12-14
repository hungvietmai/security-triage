"""Lists across scans: every scan, a project's scans and snapshots, the overview, many scans' units.

Every count must equal what the scan's own page shows (`GET /scans/{id}`), a scan without a result
counts nothing, and the `latest` scope never counts the same code twice.
"""

from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from tests.workflows.scans import seed

UNITS: list[seed.UnitRow] = [
    ("a", "review", "review", "P1"),
    ("b", "review", "reference", "P2"),
    ("c", "filtered", None, "U"),
    ("d", "out_of_scope", None, "P3"),
    ("e", "review", None, "P4"),  # a scan written without lists: on the review list
]


def _get(client: TestClient, path: str, **params: Any) -> Any:
    response = client.get(f"/api/v1{path}", params=params)
    assert response.status_code == 200, response.text
    return response.json()


def _world(engine: Engine) -> dict[str, Any]:
    """Two projects; project A has one snapshot scanned three times (two under one profile)."""
    with Session(engine) as session:
        a = seed.project(session, "Alpha")
        b = seed.project(session, "Beta")
        snap_a = seed.snapshot(session, a, "npm:alpha@1.0.0")
        snap_b = seed.snapshot(session, b, "github:owner/beta@" + "1" * 40, kind="github_tarball")
        old = seed.scan(session, snap_a, units=UNITS[:2], minutes=0, stale=True)
        new = seed.scan(session, snap_a, units=UNITS, minutes=10, stale=True)
        other_profile = seed.scan(
            session,
            snap_a,
            profile="multi-cwe-v0.26",
            composite=True,
            units=[("x", "review", "review", "P2")],
            minutes=20,
        )
        failed = seed.scan(session, snap_a, status="failed", minutes=30)
        running = seed.scan(session, snap_b, status="running", minutes=40)
        beta = seed.scan(session, snap_b, units=[("y", "filtered", None, "U")], minutes=5)
        return {
            "a": a.id,
            "b": b.id,
            "snap_a": snap_a.id,
            "old": old,
            "new": new,
            "other_profile": other_profile,
            "failed": failed,
            "running": running,
            "beta": beta,
        }


def test_the_scan_list_is_newest_first_and_counts_like_each_scan_page(
    client: TestClient, engine: Engine
) -> None:
    world = _world(engine)
    page = _get(client, "/scans")
    assert page["total"] == 6
    ids = [item["id"] for item in page["items"]]
    assert ids[0] == str(world["running"].scan_id)
    assert ids[-1] == str(world["old"].scan_id)
    by_id = {item["id"]: item for item in page["items"]}
    for key in ("old", "new", "other_profile", "beta"):
        scan_id = str(world[key].scan_id)
        counts = by_id[scan_id]["counts"]
        scan_page = _get(client, f"/scans/{scan_id}")
        disposition = scan_page["disposition_counts"]
        assert counts["units"] == sum(scan_page["unit_counts"].values()), key
        for bucket in ("review", "reference", "filtered", "out_of_scope"):
            assert counts[bucket] == disposition.get(bucket, 0), (key, bucket)
    # The stale unit of another version is never counted.
    assert by_id[str(world["new"].scan_id)]["counts"] == {
        "units": 5,
        "review": 2,
        "reference": 1,
        "filtered": 1,
        "out_of_scope": 1,
    }
    for key in ("failed", "running"):
        item = by_id[str(world[key].scan_id)]
        assert item["counts"] is None and item["verdicts"] is None
    assert by_id[str(world["beta"].scan_id)]["project_name"] == "Beta"
    assert by_id[str(world["beta"].scan_id)]["snapshot"]["source_kind"] == "github_tarball"


def test_scan_list_filters_sort_and_pages(client: TestClient, engine: Engine) -> None:
    world = _world(engine)
    assert _get(client, "/scans", status="failed")["total"] == 1
    assert _get(client, "/scans", project_id=str(world["b"]))["total"] == 2
    assert _get(client, f"/projects/{world['b']}/scans")["total"] == 2
    assert _get(client, "/scans", profile="multi-cwe-v0.26")["total"] == 1
    assert _get(client, "/scans", q="BETA")["total"] == 2  # project name, case-insensitive
    assert _get(client, "/scans", q="alpha@1")["total"] == 4  # source coordinate
    oldest = _get(client, "/scans", sort="created_at", limit=1)
    assert oldest["items"][0]["id"] == str(world["old"].scan_id)
    seen: list[str] = []
    for offset in range(0, 6, 4):
        seen += [item["id"] for item in _get(client, "/scans", limit=4, offset=offset)["items"]]
    assert len(seen) == len(set(seen)) == 6
    assert _get(client, "/scan-profiles") == ["command-injection-v0.5", "multi-cwe-v0.26"]


def test_unknown_projects_answer_404(client: TestClient, engine: Engine) -> None:
    _world(engine)
    missing = "00000000-0000-0000-0000-000000000000"
    for path in (f"/projects/{missing}/scans", f"/projects/{missing}/snapshots"):
        assert client.get(f"/api/v1{path}").status_code == 404
    for path in ("/scans", "/overview", "/units"):
        assert client.get(f"/api/v1{path}", params={"project_id": missing}).status_code == 404


def test_a_project_lists_its_snapshots_with_scan_count_and_latest_scan(
    client: TestClient, engine: Engine
) -> None:
    world = _world(engine)
    page = _get(client, f"/projects/{world['a']}/snapshots")
    assert page["total"] == 1
    item = page["items"][0]
    assert item["id"] == str(world["snap_a"])
    assert item["scan_count"] == 4
    assert item["latest_scan"]["id"] == str(world["failed"].scan_id)
    assert item["latest_scan"]["status"] == "failed"


def test_the_overview_counts_the_latest_result_of_each_snapshot_and_profile(
    client: TestClient, engine: Engine
) -> None:
    world = _world(engine)
    overview = _get(client, "/overview")
    assert overview["projects"] == 2 and overview["snapshots"] == 2
    assert overview["scans"] == {
        "total": 6,
        "queued": 0,
        "running": 1,
        "completed": 4,
        "partial": 0,
        "failed": 1,
        "interrupted": 0,
        "cancelled": 0,
    }
    # Latest: `new` (not `old`, same snapshot and profile), `other_profile` and `beta`.
    assert overview["result_scans"] == 3
    expected = {"units": 7, "review": 3, "reference": 1, "filtered": 2, "out_of_scope": 1}
    assert overview["units"] == expected
    everything = _get(client, "/overview", scope="all")
    assert everything["result_scans"] == 4
    assert everything["units"]["units"] == 9  # `old` adds its two units
    project_a = _get(client, "/overview", project_id=str(world["a"]))
    assert project_a["projects"] == 1 and project_a["scans"]["total"] == 4
    assert project_a["units"]["units"] == 6


def test_units_of_many_scans_add_up_to_the_overview(client: TestClient, engine: Engine) -> None:
    _world(engine)
    overview = _get(client, "/overview")
    assert _get(client, "/units", limit=100)["total"] == overview["units"]["units"]
    for bucket in ("review", "reference", "filtered", "out_of_scope"):
        assert _get(client, "/units", list=bucket)["total"] == overview["units"][bucket], bucket


def test_units_of_many_scans_are_in_placement_order_with_their_scan(
    client: TestClient, engine: Engine
) -> None:
    world = _world(engine)
    items = _get(client, "/units", limit=100)["items"]
    keys = [item["unit_key"] for item in items]
    # Review list (by tier: a P1, x P2, e P4), reference (b), then the others by tier.
    assert keys[:4] == ["a", "x", "e", "b"]
    assert set(keys[4:]) == {"c", "y", "d"}
    first = items[0]
    assert first["scan"]["id"] == str(world["new"].scan_id)
    assert first["scan"]["project_name"] == "Alpha"
    assert first["scan"]["snapshot"]["source_coordinate"] == "npm:alpha@1.0.0"
    assert first["analysis_family"] == "command-injection"
    assert first["current_verdict"] is None
    assert "stale" not in keys


def test_units_of_many_scans_filter_by_family_tier_tool_path_and_project(
    client: TestClient, engine: Engine
) -> None:
    world = _world(engine)
    # The single-profile scans' units carry no family of their own; it follows the profile.
    assert _get(client, "/units", family="command-injection")["total"] == 7
    assert _get(client, "/units", family="sql-injection")["total"] == 0
    assert _get(client, "/units", tier="P1")["total"] == 1
    assert _get(client, "/units", tool="semgrep")["total"] == 7
    assert _get(client, "/units", tool="codeql")["total"] == 0
    assert _get(client, "/units", q="SRC/A.JS")["total"] == 1
    assert _get(client, "/units", project_id=str(world["b"]))["total"] == 1
    assert _get(client, "/units", scope="all")["total"] == 9


def test_units_of_many_scans_serve_the_word_loc_not_gan(client: TestClient, engine: Engine) -> None:
    _world(engine)
    filtered = _get(client, "/units", list="filtered")["items"]
    assert filtered and all(item["reason"].startswith("Đã lọc khỏi") for item in filtered)
    reference = _get(client, "/units", list="reference")["items"][0]
    assert "đã lọc theo bằng chứng" in reference["review_list"]["reason"]


def test_partial_scans_held_units_and_profile_id_count_like_the_scan_page(
    client: TestClient, engine: Engine
) -> None:
    """A partial scan has a result; a single-profile scan's held units (composition version)
    count; the worker's `profile_id` names the profile; a composite scan's units keep their own
    versions.
    """
    with Session(engine) as session:
        owner = seed.project(session, "Gamma")
        snap = seed.snapshot(session, owner, "npm:gamma@1.0.0")
        partial = seed.scan(
            session,
            snap,
            status="partial",
            profile="minimal",
            profile_id="command-injection-v0.5",
            units=[("p1", "review", "review", "P1")],
            held=[("h1", "review", None, "U")],
            stale=True,
        )
        composite = seed.scan(
            session,
            snap,
            profile="multi-cwe-v0.26",
            composite=True,
            units=[("c1", "filtered", None, "U"), ("c2", "review", "reference", "P2")],
            minutes=5,
        )
    page = {item["id"]: item for item in _get(client, "/scans")["items"]}
    for made in (partial, composite):
        scan_page = _get(client, f"/scans/{made.scan_id}")
        counts = page[str(made.scan_id)]["counts"]
        assert counts["units"] == sum(scan_page["unit_counts"].values())
        for bucket in ("review", "reference", "filtered"):
            assert counts[bucket] == scan_page["disposition_counts"].get(bucket, 0), bucket
    assert page[str(partial.scan_id)]["profile"] == "command-injection-v0.5"
    assert page[str(partial.scan_id)]["counts"] == {
        "units": 2,
        "review": 2,
        "reference": 0,
        "filtered": 0,
        "out_of_scope": 0,
    }
    overview = _get(client, "/overview")
    assert overview["result_scans"] == 2 and overview["units"]["units"] == 4
    keys = {item["unit_key"] for item in _get(client, "/units")["items"]}
    assert keys == {"p1", "h1", "c1", "c2"}
    assert _get(client, "/scan-profiles") == ["command-injection-v0.5", "multi-cwe-v0.26"]
    missing = "00000000-0000-0000-0000-000000000000"
    assert client.get("/api/v1/scan-profiles", params={"project_id": missing}).status_code == 404
