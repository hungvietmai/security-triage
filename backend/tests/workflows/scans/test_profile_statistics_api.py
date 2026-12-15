"""Statistics per analysis configuration (scan profile): `/overview` and `/units` with `profile`.

Within one profile only the newest scan with a result of each snapshot counts (repeated scans are
never added up); scans without a result count as scans but never as results; profiles are never
merged, and `by_profile` gives each one apart whatever the filter.
"""

from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from tests.workflows.scans import seed

BUCKETS = ("review", "reference", "filtered", "out_of_scope")
IMPROVED, THESIS, OTHER = "minimal-v0.3", "minimal-v0.2", "command-injection-v0.5"


def _get(client: TestClient, path: str, **params: Any) -> Any:
    response = client.get(f"/api/v1{path}", params=params)
    assert response.status_code == 200, response.text
    return response.json()


def _review(client: TestClient, made: seed.Seeded, key: str, verdict: str) -> None:
    response = client.post(
        f"/api/v1/scans/{made.scan_id}/units/{made.unit_ids[key]}/reviews",
        json={"verdict": verdict},
    )
    assert response.status_code == 201, response.text


def _world(engine: Engine) -> dict[str, Any]:
    """Project A: snapshot S1 scanned twice under minimal-v0.3, once under minimal-v0.2, and five
    times more under minimal-v0.3 without a result (newer than the counted one); snapshot S2 has
    one partial minimal-v0.3 scan. Project B: snapshot S3 scanned under another profile."""
    with Session(engine) as session:
        a = seed.project(session, "Alpha")
        b = seed.project(session, "Beta")
        s1 = seed.snapshot(session, a, "npm:alpha@1.0.0")
        s2 = seed.snapshot(session, a, "npm:alpha@2.0.0")
        s3 = seed.snapshot(session, b, "npm:beta@1.0.0")
        seed.snapshot(session, b, "npm:beta@2.0.0")  # stored, never scanned
        old = seed.scan(
            session,
            s1,
            profile=IMPROVED,
            composite=True,
            units=[("a", "review", "review", "P1"), ("b", "filtered", None, "U")],
            minutes=0,
        )
        new = seed.scan(
            session,
            s1,
            profile=IMPROVED,
            composite=True,
            units=[
                ("a", "review", "review", "P1"),
                ("c", "review", "reference", "P2"),
                ("d", "out_of_scope", None, "P3"),
            ],
            minutes=10,
        )
        thesis = seed.scan(
            session,
            s1,
            profile=THESIS,
            composite=True,
            units=[("a", "review", "review", "P1"), ("c", "review", "review", "P2")],
            minutes=15,
        )
        # Newer than `new`, without a result: counted as scans, never as results.
        for offset, status in enumerate(
            ("queued", "running", "failed", "interrupted", "cancelled"), start=20
        ):
            seed.scan(session, s1, profile=IMPROVED, status=status, minutes=offset)
        partial = seed.scan(
            session,
            s2,
            profile=IMPROVED,
            composite=True,
            status="partial",
            units=[("p", "review", "review", "U")],
            minutes=30,
        )
        other = seed.scan(
            session,
            s3,
            profile=OTHER,
            units=[("x", "review", "review", "P1"), ("y", "filtered", None, "U")],
            stale=True,
            minutes=5,
        )
        return {
            "a": a.id,
            "b": b.id,
            "old": old,
            "new": new,
            "thesis": thesis,
            "partial": partial,
            "other": other,
        }


def test_one_profile_counts_only_its_newest_result_of_each_snapshot(
    client: TestClient, engine: Engine
) -> None:
    _world(engine)
    improved = _get(client, "/overview", profile=IMPROVED)
    assert improved["profile"] == IMPROVED and improved["spans_profiles"] is False
    # Every minimal-v0.3 scan by state; results only from completed and partial scans.
    assert improved["scans"] == {
        "total": 8,
        "queued": 1,
        "running": 1,
        "completed": 2,
        "partial": 1,
        "failed": 1,
        "interrupted": 1,
        "cancelled": 1,
    }
    # `new` (not `old`: same snapshot and profile) and the partial scan of S2.
    assert improved["result_scans"] == 2
    assert improved["snapshots_with_result"] == 2
    assert improved["units"] == {
        "units": 4,
        "review": 2,
        "reference": 1,
        "filtered": 0,
        "out_of_scope": 1,
    }
    # Projects and snapshots do not depend on the profile.
    assert improved["projects"] == 2 and improved["snapshots"] == 4

    thesis = _get(client, "/overview", profile=THESIS)
    assert thesis["result_scans"] == 1 and thesis["snapshots_with_result"] == 1
    assert thesis["scans"]["total"] == 1
    assert thesis["units"] == {
        "units": 2,
        "review": 2,
        "reference": 0,
        "filtered": 0,
        "out_of_scope": 0,
    }

    # `all` adds the repeated scan (cumulative), still within the profile.
    cumulative = _get(client, "/overview", profile=IMPROVED, scope="all")
    assert cumulative["result_scans"] == 3
    assert cumulative["snapshots_with_result"] == 2
    assert cumulative["units"]["units"] == 6


def test_every_profile_is_counted_apart_and_never_merged(
    client: TestClient, engine: Engine
) -> None:
    _world(engine)
    everything = _get(client, "/overview")
    assert everything["profile"] is None and everything["spans_profiles"] is True
    assert [entry["profile"] for entry in everything["by_profile"]] == [OTHER, THESIS, IMPROVED]
    # Location "a" of S1 is a unit under minimal-v0.3 and under minimal-v0.2: counted once per
    # profile, never merged into one.
    assert everything["units"]["units"] == 4 + 2 + 2
    assert everything["result_scans"] == 4
    # A snapshot scanned under two profiles is one snapshot with a result.
    assert everything["snapshots_with_result"] == 3
    assert everything["scans"]["total"] == 10
    for key in ("units", "verdicts"):
        summed: dict[str, int] = {}
        for entry in everything["by_profile"]:
            for name, value in entry[key].items():
                summed[name] = summed.get(name, 0) + value
        assert summed == everything[key], key
    # Each entry is the overview filtered to its profile, whatever filter is applied.
    for filtered in (None, IMPROVED):
        params = {"profile": filtered} if filtered else {}
        listed = _get(client, "/overview", **params)["by_profile"]
        assert listed == everything["by_profile"]
    for entry in everything["by_profile"]:
        alone = _get(client, "/overview", profile=entry["profile"])
        for key in ("scans", "result_scans", "snapshots_with_result", "units", "verdicts"):
            assert alone[key] == entry[key], (entry["profile"], key)


def test_units_add_up_to_the_overview_for_each_profile_and_for_all(
    client: TestClient, engine: Engine
) -> None:
    world = _world(engine)
    for profile in (IMPROVED, THESIS, OTHER, None):
        params = {"profile": profile} if profile else {}
        overview = _get(client, "/overview", **params)
        assert _get(client, "/units", limit=100, **params)["total"] == overview["units"]["units"]
        for bucket in BUCKETS:
            listed = _get(client, "/units", list=bucket, **params)["total"]
            assert listed == overview["units"][bucket], (profile, bucket)
    items = _get(client, "/units", profile=IMPROVED, limit=100)["items"]
    assert {item["scan"]["profile"] for item in items} == {IMPROVED}
    assert {item["scan"]["id"] for item in items} == {
        str(world["new"].scan_id),
        str(world["partial"].scan_id),
    }
    # Without a profile the same location appears once per profile, each with its own scan.
    everything = _get(client, "/units", limit=100)["items"]
    a_rows = [item for item in everything if item["unit_key"] == "a"]
    assert sorted(item["scan"]["profile"] for item in a_rows) == [THESIS, IMPROVED]
    assert _get(client, "/units", profile=IMPROVED, scope="all", limit=100)["total"] == 6


def test_verdicts_are_counted_under_the_profile_of_their_scan(
    client: TestClient, engine: Engine
) -> None:
    world = _world(engine)
    _review(client, world["new"], "a", "confirmed")
    _review(client, world["new"], "d", "false_positive")
    _review(client, world["thesis"], "a", "uncertain")
    # A verdict on the older scan of the same snapshot and profile is not counted in `latest`.
    _review(client, world["old"], "b", "false_positive")
    improved = _get(client, "/overview", profile=IMPROVED)["verdicts"]
    assert improved == {
        "reviewed": 2,
        "reviewed_on_review_list": 1,
        "confirmed": 1,
        "false_positive": 1,
        "uncertain": 0,
    }
    thesis = _get(client, "/overview", profile=THESIS)["verdicts"]
    assert thesis["reviewed"] == 1 and thesis["uncertain"] == 1
    assert _get(client, "/overview", profile=IMPROVED, scope="all")["verdicts"]["reviewed"] == 3
    assert _get(client, "/overview")["verdicts"]["reviewed"] == 3
    confirmed = _get(client, "/units", profile=THESIS, verdict="confirmed")
    assert confirmed["total"] == 0
    assert _get(client, "/units", profile=THESIS, verdict="uncertain")["total"] == 1
    assert _get(client, "/units", profile=IMPROVED, verdict="unreviewed")["total"] == 2


def test_a_project_and_a_profile_combine(client: TestClient, engine: Engine) -> None:
    world = _world(engine)
    beta = _get(client, "/overview", project_id=str(world["b"]), profile=IMPROVED)
    assert beta["projects"] == 1 and beta["snapshots"] == 2
    assert beta["scans"]["total"] == 0 and beta["result_scans"] == 0
    assert beta["units"]["units"] == 0
    assert [entry["profile"] for entry in beta["by_profile"]] == [OTHER]
    alpha = _get(client, "/overview", project_id=str(world["a"]))
    assert [entry["profile"] for entry in alpha["by_profile"]] == [THESIS, IMPROVED]
    assert _get(client, "/units", project_id=str(world["b"]), profile=OTHER)["total"] == 2


def test_a_registered_profile_without_scans_has_zeros(client: TestClient, engine: Engine) -> None:
    _world(engine)
    empty = _get(client, "/overview", profile="minimal-v0.1")
    assert empty["profile"] == "minimal-v0.1"
    assert empty["scans"]["total"] == 0 and empty["result_scans"] == 0
    assert empty["snapshots_with_result"] == 0
    assert empty["units"] == {"units": 0} | dict.fromkeys(BUCKETS, 0)
    assert empty["verdicts"]["reviewed"] == 0
    # by_profile still names the profiles that do have results, so the page can point to them.
    assert len(empty["by_profile"]) == 3
    assert _get(client, "/units", profile="minimal-v0.1")["total"] == 0


@pytest.mark.parametrize("path", ["/overview", "/units"])
def test_an_unknown_profile_answers_404(client: TestClient, engine: Engine, path: str) -> None:
    _world(engine)
    response = client.get(f"/api/v1{path}", params={"profile": "no-such-profile"})
    assert response.status_code == 404
    assert response.json() == {"detail": "Scan profile not found"}
    too_long = client.get(f"/api/v1{path}", params={"profile": "x" * 81})
    assert too_long.status_code == 422


def test_a_profile_only_stored_scans_used_is_known(client: TestClient, engine: Engine) -> None:
    """A profile no longer registered stays readable for the scans that ran it."""
    with Session(engine) as session:
        owner = seed.project(session, "Legacy")
        seed.scan(
            session,
            seed.snapshot(session, owner),
            profile="retired-profile-v9",
            units=[("r", "review", "review", "P1")],
        )
    assert _get(client, "/overview", profile="retired-profile-v9")["units"]["units"] == 1
    assert _get(client, "/units", profile="retired-profile-v9")["total"] == 1


def test_scans_without_a_profile_have_their_own_entry(client: TestClient, engine: Engine) -> None:
    """A scan whose config names no profile is not dropped from the per-profile breakdown, so the
    entries still add up to the unfiltered totals."""
    with Session(engine) as session:
        owner = seed.project(session, "Old")
        made = seed.scan(
            session, seed.snapshot(session, owner), units=[("n", "review", "review", "P1")]
        )
        from app.features.scans.models import Scan

        scan = session.get_one(Scan, made.scan_id)
        scan.config = {}
        session.commit()
    everything = _get(client, "/overview")
    assert [entry["profile"] for entry in everything["by_profile"]] == [None]
    assert everything["by_profile"][0]["units"]["units"] == 1
    assert everything["units"]["units"] == 1
    assert everything["spans_profiles"] is False
    # Only "every profile" includes them; a set of named profiles never does.
    named = _get(client, "/overview", profile=[IMPROVED, THESIS])
    assert named["scans"]["total"] == 0 and named["units"]["units"] == 0
    assert _get(client, "/units", profile=[IMPROVED, THESIS])["total"] == 0
    assert _get(client, "/units")["total"] == 1


def _sum(entries: list[dict[str, Any]], key: str) -> Any:
    """The counts of several `by_profile` entries added up, key by key."""
    if key == "result_scans":
        return sum(entry[key] for entry in entries)
    summed: dict[str, int] = {}
    for entry in entries:
        for name, value in entry[key].items():
            summed[name] = summed.get(name, 0) + value
    return summed


def test_a_set_of_profiles_counts_the_sum_of_its_entries(
    client: TestClient, engine: Engine
) -> None:
    """`profile` repeated: the counts of exactly those profiles, each counted on its own and then
    added up; `by_profile` stays complete so a page can still name the others."""
    _world(engine)
    everything = _get(client, "/overview")
    entries = {entry["profile"]: entry for entry in everything["by_profile"]}
    pair = _get(client, "/overview", profile=[IMPROVED, THESIS])
    assert pair["profiles"] == [THESIS, IMPROVED] and pair["profile"] is None
    # Two profiles' results: the same location "a" of S1 is a unit of each.
    assert pair["spans_profiles"] is True
    chosen = [entries[IMPROVED], entries[THESIS]]
    for key in ("scans", "result_scans", "units", "verdicts"):
        assert pair[key] == _sum(chosen, key), key
    assert pair["scans"]["total"] == 9 and pair["units"]["units"] == 4 + 2
    # S1 has a counted result under both profiles: one snapshot, not two.
    assert pair["snapshots_with_result"] == 2
    assert (
        entries[IMPROVED]["snapshots_with_result"] + entries[THESIS]["snapshots_with_result"] == 3
    )
    assert pair["by_profile"] == everything["by_profile"]
    assert pair["projects"] == everything["projects"]
    assert pair["snapshots"] == everything["snapshots"]
    # The cumulative scope works per profile in a set as well.
    cumulative = _get(client, "/overview", profile=[IMPROVED, THESIS], scope="all")
    assert cumulative["result_scans"] == 3 + 1
    assert cumulative["units"]["units"] == 6 + 2


def test_the_units_of_a_set_of_profiles_add_up_to_its_overview(
    client: TestClient, engine: Engine
) -> None:
    world = _world(engine)
    for scope in ("latest", "all"):
        pair = {"profile": [IMPROVED, THESIS], "scope": scope}
        overview = _get(client, "/overview", **pair)
        assert _get(client, "/units", limit=100, **pair)["total"] == overview["units"]["units"]
        for bucket in BUCKETS:
            listed = _get(client, "/units", list=bucket, **pair)["total"]
            assert listed == overview["units"][bucket], (scope, bucket)
    items = _get(client, "/units", profile=[IMPROVED, THESIS], limit=100)["items"]
    assert {item["scan"]["profile"] for item in items} == {IMPROVED, THESIS}
    # The other profile's units are not listed, and location "a" appears once per profile.
    assert str(world["other"].scan_id) not in {item["scan"]["id"] for item in items}
    a_rows = [item for item in items if item["unit_key"] == "a"]
    assert sorted(item["scan"]["profile"] for item in a_rows) == [THESIS, IMPROVED]


def test_a_set_of_one_profile_reads_as_that_profile(client: TestClient, engine: Engine) -> None:
    """One name (the form every client used before sets existed) and one name given twice give
    the same answer: counted once, `profile` names it."""
    _world(engine)
    once = _get(client, "/overview", profile=IMPROVED)
    twice = _get(client, "/overview", profile=[IMPROVED, IMPROVED])
    assert once == twice
    assert once["profile"] == IMPROVED and once["profiles"] == [IMPROVED]
    assert once["scans"]["total"] == 8
    assert _get(client, "/units", profile=[IMPROVED, IMPROVED])["total"] == 4
    # Without a filter: every profile, and the echo says so.
    everything = _get(client, "/overview")
    assert everything["profile"] is None and everything["profiles"] is None


def test_a_set_with_profiles_without_results_or_without_scans(
    client: TestClient, engine: Engine
) -> None:
    """A registered profile without scans adds zeros; a set whose results come from one profile
    does not span profiles."""
    _world(engine)
    pair = _get(client, "/overview", profile=[THESIS, "minimal-v0.1"])
    assert pair["profiles"] == ["minimal-v0.1", THESIS]
    assert pair["spans_profiles"] is False
    thesis = _get(client, "/overview", profile=THESIS)
    for key in ("scans", "result_scans", "snapshots_with_result", "units", "verdicts"):
        assert pair[key] == thesis[key], key


@pytest.mark.parametrize("path", ["/overview", "/units"])
def test_a_set_with_an_unknown_profile_answers_404(
    client: TestClient, engine: Engine, path: str
) -> None:
    _world(engine)
    response = client.get(f"/api/v1{path}", params={"profile": [IMPROVED, "no-such-profile"]})
    assert response.status_code == 404
    assert response.json() == {"detail": "Scan profile not found"}
    too_long = client.get(f"/api/v1{path}", params={"profile": [IMPROVED, "x" * 81]})
    assert too_long.status_code == 422
    too_many = client.get(f"/api/v1{path}", params={"profile": [IMPROVED] * 21})
    assert too_many.status_code == 422
