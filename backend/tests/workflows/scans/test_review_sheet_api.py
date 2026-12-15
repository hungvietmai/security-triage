"""The review sheet: a reviewer's verdicts on units, kept apart from everything the analysis wrote.

A verdict is added, never edited: the newest is current and the older ones are its history. It is
keyed by the unit key, so it survives units written again. No disposition, list, count, report or
SARIF export changes because of a verdict.
"""

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import Engine, delete
from sqlalchemy.orm import Session

from app.features.projects.models import Project
from app.features.reviews.models import UnitReview
from app.features.triage.models import LocationUnit
from tests.workflows.scans import seed

UNITS: list[seed.UnitRow] = [
    ("a", "review", "review", "P1"),
    ("b", "review", "reference", "P2"),
    ("c", "filtered", None, "U"),
]


def _make(engine: Engine, status: str = "completed") -> seed.Seeded:
    with Session(engine) as session:
        owner = seed.project(session)
        return seed.scan(session, seed.snapshot(session, owner), status=status, units=UNITS)


def _post(client: TestClient, made: seed.Seeded, key: str, **body: Any) -> Any:
    return client.post(
        f"/api/v1/scans/{made.scan_id}/units/{made.unit_ids[key]}/reviews", json=body
    )


def test_a_verdict_becomes_current_and_earlier_ones_stay_as_history(
    client: TestClient, engine: Engine
) -> None:
    made = _make(engine)
    first = _post(client, made, "a", verdict="uncertain", reviewer="  An  ", note="")
    assert first.status_code == 201, first.text
    assert first.json()["reviewer"] == "An" and first.json()["note"] is None
    second = _post(client, made, "a", verdict="confirmed", note="Lệnh lấy từ req.query")
    assert second.status_code == 201
    history = client.get(f"/api/v1/scans/{made.scan_id}/units/{made.unit_ids['a']}/reviews")
    assert history.status_code == 200
    body = history.json()
    assert body["current"]["verdict"] == "confirmed"
    assert [entry["verdict"] for entry in body["history"]] == ["confirmed", "uncertain"]
    assert body["unit_key"] == "a"


def test_the_sheet_lists_current_verdicts_and_counts_the_review_list(
    client: TestClient, engine: Engine
) -> None:
    made = _make(engine)
    _post(client, made, "a", verdict="false_positive")
    _post(client, made, "b", verdict="uncertain")
    _post(client, made, "b", verdict="confirmed")
    sheet = client.get(f"/api/v1/scans/{made.scan_id}/reviews").json()
    assert [(item["unit_key"], item["verdict"]) for item in sheet["items"]] == [
        ("a", "false_positive"),
        ("b", "confirmed"),
    ]
    assert sheet["items"][1]["bucket"] == "reference"
    assert sheet["counts"] == {
        "units": 3,
        "review_list": 1,
        "reviewed": 2,
        "reviewed_on_review_list": 1,
        "confirmed": 1,
        "false_positive": 1,
        "uncertain": 0,
    }
    listed = client.get("/api/v1/scans").json()["items"][0]["verdicts"]
    assert {key: listed[key] for key in ("reviewed", "confirmed", "false_positive")} == {
        "reviewed": 2,
        "confirmed": 1,
        "false_positive": 1,
    }
    unreviewed = client.get("/api/v1/units", params={"verdict": "unreviewed"}).json()
    assert [item["unit_key"] for item in unreviewed["items"]] == ["c"]
    confirmed = client.get("/api/v1/units", params={"verdict": "confirmed"}).json()["items"]
    assert confirmed[0]["current_verdict"]["verdict"] == "confirmed"


def test_the_sheet_of_a_scan_put_away_still_counts_its_units_and_verdicts(
    client: TestClient, engine: Engine
) -> None:
    """Archiving or trashing hides a scan from lists and statistics, not from its own sheet."""
    made = _make(engine)
    _post(client, made, "a", verdict="false_positive")
    _post(client, made, "b", verdict="confirmed")
    before = client.get(f"/api/v1/scans/{made.scan_id}/reviews").json()["counts"]
    assert before["units"] == 3 and before["review_list"] == 1 and before["reviewed"] == 2
    for state in ("archived_at", "trashed_at"):
        with Session(engine) as session:
            project = session.get_one(Project, made.project_id)
            setattr(project, state, datetime.now(UTC))
            session.commit()
        sheet = client.get(f"/api/v1/scans/{made.scan_id}/reviews")
        assert sheet.status_code == 200, (state, sheet.text)
        assert sheet.json()["counts"] == before, state


def test_a_verdict_changes_nothing_the_analysis_wrote(client: TestClient, engine: Engine) -> None:
    made = _make(engine)
    base = f"/api/v1/scans/{made.scan_id}"
    before = [client.get(base + path).json() for path in ("", "/units", "/report", "/report.sarif")]
    for key in ("a", "b", "c"):
        assert _post(client, made, key, verdict="false_positive").status_code == 201
    after = [client.get(base + path).json() for path in ("", "/units", "/report", "/report.sarif")]
    assert after == before


def test_only_a_scan_with_a_result_can_be_reviewed(client: TestClient, engine: Engine) -> None:
    for status in ("queued", "running", "failed", "interrupted", "cancelled"):
        made = _make(engine, status=status)
        response = _post(client, made, "a", verdict="confirmed")
        assert response.status_code == 409, status
        assert "completed or partial" in response.json()["detail"]
    partial = _make(engine, status="partial")
    assert _post(client, partial, "a", verdict="confirmed").status_code == 201


def test_unknown_units_and_bad_verdicts_are_refused(client: TestClient, engine: Engine) -> None:
    made = _make(engine)
    missing = client.post(
        f"/api/v1/scans/{made.scan_id}/units/{uuid.uuid4()}/reviews", json={"verdict": "confirmed"}
    )
    assert missing.status_code == 404
    assert missing.json() == {"detail": "Location unit not found in this scan"}
    assert _post(client, made, "a", verdict="safe").status_code == 422
    assert _post(client, made, "a", verdict="confirmed", extra=1).status_code == 422
    assert _post(client, made, "a", verdict="confirmed", note="x" * 4001).status_code == 422


def test_a_verdict_survives_units_written_again_under_the_same_key(
    client: TestClient, engine: Engine
) -> None:
    made = _make(engine)
    _post(client, made, "a", verdict="confirmed")
    with Session(engine) as session:
        # Persistence replaces a scan's units as a whole: the unit gets a new id, same key.
        session.execute(delete(LocationUnit).where(LocationUnit.id == made.unit_ids["a"]))
        session.commit()
        assert session.query(UnitReview).filter(UnitReview.unit_key == "a").count() == 1
        from app.features.scans.models import Scan, ToolRun

        scan = session.get_one(Scan, made.scan_id)
        run = session.query(ToolRun).filter(ToolRun.scan_id == scan.id).one()
        new_id = seed._unit(
            session,
            scan,
            run,
            10,
            "a",
            "review",
            "review",
            "P1",
            family=None,
            versions=("rec-v1", "pol-v1"),
        )
        session.commit()
    sheet = client.get(f"/api/v1/scans/{made.scan_id}/reviews").json()
    assert [(item["unit_id"], item["verdict"]) for item in sheet["items"]] == [
        (str(new_id), "confirmed")
    ]


def test_deleting_a_scan_deletes_its_verdicts(engine: Engine, client: TestClient) -> None:
    made = _make(engine)
    _post(client, made, "a", verdict="confirmed")
    with Session(engine) as session:
        from app.features.scans.models import Scan

        session.execute(delete(Scan).where(Scan.id == made.scan_id))
        session.commit()
        assert session.query(UnitReview).count() == 0
