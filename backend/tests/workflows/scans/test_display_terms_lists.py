"""Data that happens to contain the word "gạn" is served as stored on the lists across scans.

Only the application's own prose is rewritten (`app.workflows.scans.terms`): a scanned path, a
project name and a reviewer's note are data.
"""

from fastapi.testclient import TestClient
from sqlalchemy import Engine, update
from sqlalchemy.orm import Session

from app.features.triage.models import LocationUnit
from tests.workflows.scans import seed

UNITS: list[seed.UnitRow] = [("a", "filtered", None, "U"), ("b", "review", "reference", "P2")]


def test_paths_names_and_notes_that_contain_gan_are_served_as_stored(
    client: TestClient, engine: Engine
) -> None:
    """A scanned path, a project name and a reviewer's note are data, not the app's prose."""
    with Session(engine) as session:
        owner = seed.project(session, "Thử gạn")
        made = seed.scan(session, seed.snapshot(session, owner), units=UNITS)
        session.execute(
            update(LocationUnit)
            .where(LocationUnit.id == made.unit_ids["a"])
            .values(path="src/gạn/app.js")
        )
        session.commit()
    base = f"/api/v1/scans/{made.scan_id}"
    note = client.post(
        f"{base}/units/{made.unit_ids['a']}/reviews",
        json={"verdict": "uncertain", "note": "không gạn"},
    )
    assert note.status_code == 201
    listed = {item["unit_key"]: item for item in client.get("/api/v1/units").json()["items"]}
    assert listed["a"]["path"] == "src/gạn/app.js"
    assert listed["a"]["scan"]["project_name"] == "Thử gạn"
    assert listed["a"]["current_verdict"]["note"] == "không gạn"
    assert listed["a"]["reason"].startswith("Đã lọc")
    detail = client.get(f"{base}/units/{made.unit_ids['a']}").json()
    assert detail["path"] == "src/gạn/app.js" and detail["reason"].startswith("Đã lọc")
    units = {item["unit_key"]: item for item in client.get(f"{base}/units").json()["items"]}
    assert units["a"]["path"] == "src/gạn/app.js"
