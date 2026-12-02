"""The `placement` order of the unit list shows the review list first, then the reference list (W5).

Presentation only and additive: `order=placement` is a new value. The default when `order` is
omitted, `order=queue` (tier, then unit key) and `order=evidence` (ties keep the queue order,
`queue_position` is the tier/key position) behave exactly as before. List membership,
dispositions and priorities are never touched.
"""

from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import Engine, update
from sqlalchemy.orm import Session

from app.features.triage.models import LocationUnit, UnitAssessment
from tests.workflows.scans.test_review_list_api import (
    ON_LIST,
    RULE_D,
    SEMGREP_ONLY,
    Row,
    _scan,
)

# (unit key, disposition, review list record, priority). By tier alone the order is a-ref (P1),
# e-ref (P2), c-out and f-filtered (U), b-rev and g-rev (P3, tie: unit key), d-rev (P4): the
# review-list and reference-list units interleave. An equally evidenced P3 review unit must not
# precede a P1 reference unit in the queue or the evidence order.
ROWS: list[tuple[str, str, dict[str, Any] | None, str]] = [
    ("a-ref", "review", SEMGREP_ONLY, "P1"),
    ("g-rev", "review", ON_LIST, "P3"),  # tied with b-rev, inserted first: key order must decide
    ("b-rev", "review", ON_LIST, "P3"),
    ("c-out", "out_of_scope", None, "U"),
    ("d-rev", "review", None, "P4"),
    ("e-ref", "review", RULE_D, "P2"),
    ("f-filtered", "filtered", None, "U"),
]
QUEUE = ["a-ref", "e-ref", "c-out", "f-filtered", "b-rev", "g-rev", "d-rev"]
PLACEMENT = ["b-rev", "g-rev", "d-rev", "a-ref", "e-ref", "c-out", "f-filtered"]


def _make(engine: Engine) -> str:
    with Session(engine) as session:
        rows: list[Row] = [(key, disposition, listed) for key, disposition, listed, _ in ROWS]
        scan_id = _scan(session, rows)
        for key, _, _, priority in ROWS:
            unit_id = session.query(LocationUnit.id).filter(LocationUnit.unit_key == key).scalar()
            session.execute(
                update(UnitAssessment)
                .where(UnitAssessment.unit_id == unit_id)
                .values(priority=priority)
            )
        session.commit()
    return scan_id


def _items(client: TestClient, scan_id: str, **params: Any) -> list[dict[str, Any]]:
    response = client.get(f"/api/v1/scans/{scan_id}/units", params={"limit": 100, **params})
    assert response.status_code == 200, response.text
    items: list[dict[str, Any]] = response.json()["items"]
    return items


def _keys(client: TestClient, scan_id: str, **params: Any) -> list[str]:
    return [item["path"].removesuffix(".py") for item in _items(client, scan_id, **params)]


def test_the_default_when_order_is_omitted_is_the_queue_order_as_before(
    client: TestClient, engine: Engine
) -> None:
    scan_id = _make(engine)
    assert _keys(client, scan_id) == QUEUE
    assert client.get(f"/api/v1/scans/{scan_id}").json()["review_order"] == "queue"


def test_an_explicit_queue_order_is_tier_then_unit_key(client: TestClient, engine: Engine) -> None:
    scan_id = _make(engine)
    assert _keys(client, scan_id, order="queue") == QUEUE


def test_the_evidence_order_keeps_ties_in_queue_order_and_queue_positions(
    client: TestClient, engine: Engine
) -> None:
    """Equal evidence: the P1 reference unit stays before the P3 review unit, as before W5."""
    scan_id = _make(engine)
    items = _items(client, scan_id, order="evidence")
    assert [item["path"].removesuffix(".py") for item in items] == QUEUE
    assert [item["review_order"]["queue_position"] for item in items] == list(range(1, 8))


def test_the_placement_order_shows_the_review_list_then_the_reference_list(
    client: TestClient, engine: Engine
) -> None:
    scan_id = _make(engine)
    # Review list by tier then unit key (b-rev and g-rev tie on P3), then the reference list,
    # then the units outside both.
    assert _keys(client, scan_id, order="placement") == PLACEMENT


def test_a_page_boundary_inside_the_placement_order_loses_and_repeats_nothing(
    client: TestClient, engine: Engine
) -> None:
    scan_id = _make(engine)
    for size in (1, 2, 3):
        pages: list[str] = []
        for offset in range(0, len(ROWS), size):
            pages += _keys(client, scan_id, order="placement", limit=size, offset=offset)
        assert pages == PLACEMENT, size
    body = client.get(
        f"/api/v1/scans/{scan_id}/units", params={"order": "placement", "limit": 2}
    ).json()
    assert body["total"] == len(ROWS)


def test_a_filter_keeps_its_meaning_and_the_counts_do_not_change(
    client: TestClient, engine: Engine
) -> None:
    scan_id = _make(engine)
    assert _keys(client, scan_id, order="placement", review_list="review") == [
        "b-rev",
        "g-rev",
        "d-rev",
    ]
    assert _keys(client, scan_id, order="placement", review_list="reference") == ["a-ref", "e-ref"]
    assert _keys(client, scan_id, order="placement", disposition="filtered") == ["f-filtered"]
    body = client.get(f"/api/v1/scans/{scan_id}").json()
    assert body["disposition_counts"]["reference"] == 2
    assert sorted(_keys(client, scan_id, order="placement")) == sorted(key for key, *_ in ROWS)
