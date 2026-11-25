"""The comparison of single-profile scans reads each unit's own alerts, once.

A single-profile scan selects its units by the reconciler and policy versions it was written with
(`service.result_filters`), which names the assessment's policy version. The comparison's unit query
did not join the assessments, so it crossed every unit with every assessment of that version in the
database: rows grew with the database (a 618-unit cpython scan never finished and exhausted the
Docker VM) and each alert was listed once per such assessment. Here three scans of one profile sit
in the database; each unit of the compared scans must list exactly its own alerts.

The comparison also takes each alert's place in /report.sarif from a light query
(`report.sarif_positions`) instead of building the whole export, and reads a scan compared with
itself once; both must give what the full computation gives.
"""

import json
import uuid
from collections import Counter

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.features.scans.models import Scan
from app.features.triage.models import LocationUnit, UnitFinding
from app.workflows.scans import compare, report
from tests.workflows.scans.fakes import PYTHON_SOURCE, FakeStorage, fake_registry, make_archive
from tests.workflows.scans.test_api import _npm, _run
from tests.workflows.scans.test_api import queued as queued  # noqa: F401


def _scan(
    client: TestClient, engine, project: str, storage: FakeStorage, package: str = "demo"
) -> str:
    archive = make_archive(
        {
            "package.json": json.dumps({"name": package, "version": "1.0.0"}),
            "app.py": PYTHON_SOURCE,
        },
        "package",
    )
    scan_id = client.post(f"/api/v1/projects/{project}/scans", json=_npm(package)).json()["scan_id"]
    assert _run(engine, scan_id, fake_registry(package, "1.0.0", archive), storage) == "completed"
    return str(scan_id)


def test_each_unit_lists_its_own_alerts_once(client: TestClient, engine, queued):
    project = client.post("/api/v1/projects", json={"name": "Compare"}).json()["id"]
    storage = FakeStorage()  # the second scan reuses the first one's stored snapshot
    first, second = _scan(client, engine, project, storage), _scan(client, engine, project, storage)
    _scan(
        client, engine, project, storage, package="other"
    )  # same profile and versions, other snapshot
    with Session(engine) as session:
        for scan_id in (first, second):
            scan = session.get_one(Scan, uuid.UUID(scan_id))
            links = Counter(
                unit_id
                for (unit_id,) in session.execute(
                    select(UnitFinding.unit_id)
                    .join(LocationUnit, LocationUnit.id == UnitFinding.unit_id)
                    .where(LocationUnit.scan_id == scan.id)
                )
            )
            units = [u for group in compare._units(session, scan).values() for u in group]
            assert units and sorted(links) == sorted(u["unit_id"] for u in units)
            for unit in units:
                raw_ids = [a["raw_id"] for a in unit["alerts"]]
                assert len(raw_ids) == len(set(raw_ids)) == links[unit["unit_id"]]


def test_comparing_two_scans_of_one_profile_counts_every_unit_once(
    client: TestClient, engine, queued
):
    project = client.post("/api/v1/projects", json={"name": "Compare"}).json()["id"]
    storage = FakeStorage()  # the second scan reuses the first one's stored snapshot
    first, second = _scan(client, engine, project, storage), _scan(client, engine, project, storage)
    _scan(client, engine, project, storage, package="other")
    comparison = client.get(f"/api/v1/scans/{second}/compare/{first}").json()
    rows = [f for f in comparison["families"] if f["scan_units"] or f["baseline_units"]]
    assert rows
    for row in rows:
        assert row["scan_units"] == row["baseline_units"] == row["unchanged"]
        assert row["new_alerts"] == 0 and row["invariant_holds"] is True
        assert row["merged"] == row["new"] == row["regrouped"] == row["removed"] == []


def test_the_light_positions_are_those_of_the_sarif_export(client: TestClient, engine, queued):
    project = client.post("/api/v1/projects", json={"name": "Compare"}).json()["id"]
    storage = FakeStorage()
    scan_id = _scan(client, engine, project, storage)
    _scan(client, engine, project, storage)
    with Session(engine) as session:
        scan = session.get_one(Scan, uuid.UUID(scan_id))
        exported: dict[uuid.UUID, tuple[int, int]] = {}
        report.build_sarif(session, scan, positions=exported)
        assert exported and report.sarif_positions(session, scan) == exported


def test_comparing_a_scan_with_itself_reads_it_once_and_gives_the_full_result(
    client: TestClient, engine, queued, monkeypatch
):
    project = client.post("/api/v1/projects", json={"name": "Compare"}).json()["id"]
    storage = FakeStorage()
    scan_id = _scan(client, engine, project, storage)
    calls: list[uuid.UUID] = []
    original = compare._units

    def counted(session, scan):
        calls.append(scan.id)
        return original(session, scan)

    with Session(engine) as session:
        scan = session.get_one(Scan, uuid.UUID(scan_id))
        monkeypatch.setattr(compare, "_units", counted)
        shortcut = compare.compare_scans(session, scan, scan)
        assert calls == [scan.id]
        monkeypatch.setattr(compare, "_units", original)
        units, again = compare._units(session, scan), compare._units(session, scan)
        twice = {key: compare._classify(group, again[key]) for key, group in units.items()}
    for row in shortcut["families"]:
        buckets = twice.get((row["family"], row["language"]))
        if buckets is None:
            continue
        assert row["unchanged"] == len(buckets["unchanged"]) == row["scan_units"]
        assert row["merged"] == row["new"] == row["removed"] == row["regrouped"] == []
