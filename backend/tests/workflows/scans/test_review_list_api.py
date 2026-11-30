"""Persistence, counts, filter and projection of the review/reference list (Task 5).

A unit of the CWE-89 member `multi-cwe-v0.31` with disposition `review` carries
`assessment["review_list"] = {"version", "list", "reason"}`. The list is stored in the column
`unit_assessments.review_list`, counted apart (`reference`) in the family and per-language
counts, selectable with `review_list=` on the unit list, and shown by the unit projection. A scan
written before the column existed has NULL there and keeps its counts.
"""

import importlib.util
import uuid
from pathlib import Path
from typing import Any

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from fastapi.testclient import TestClient
from sqlalchemy import Engine, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.features.findings.models import Finding
from app.features.projects.models import Project
from app.features.scans.models import Scan, ToolRun
from app.features.sources.models import SourceSnapshot
from app.features.triage.models import LocationUnit, UnitAssessment, UnitFinding

VERSION = "bandit-base-list-v1"
MIGRATION = Path(__file__).resolve().parents[3] / "migrations/versions/0010_unit_review_list.py"
SEMGREP_ONLY = {"version": VERSION, "list": "reference", "reason": "semgrep_only"}
RULE_D = {"version": VERSION, "list": "reference", "reason": "values_not_data_proven"}
ON_LIST = {"version": VERSION, "list": "review", "reason": None}
FAMILY: dict[str, Any] = {
    "family": "sql-injection",
    "status": "completed",
    "error": None,
    "raw_findings": 4,
    "evidence_steps": {},
    "profile_id": "sql-injection-v0.9",
    "profile_sha256": "a" * 64,
}
Row = tuple[str, str, dict[str, Any] | None]


def _scan(session: Session, rows: list[Row], snapshot_id: Any = None) -> str:
    """A composite scan with one unit per (key, disposition, review_list) row."""
    if snapshot_id is None:
        project = Project(name="Review list")
        session.add(project)
        session.flush()
        snapshot = SourceSnapshot(
            project_id=project.id, bucket="b", object_key="k", status="ready", sha256="f" * 64
        )
        session.add(snapshot)
        session.flush()
        snapshot_id = snapshot.id
    scan = Scan(
        snapshot_id=snapshot_id,
        status="completed",
        config={
            "profile": "multi-cwe-v0.31",
            "composition": {"id": "x"},
            "families": {"python": [FAMILY]},
        },
    )
    session.add(scan)
    session.flush()
    run = ToolRun(scan_id=scan.id, tool="bandit", language="python", status="completed")
    session.add(run)
    session.flush()
    for index, (key, disposition, listed) in enumerate(rows):
        unit = LocationUnit(
            scan_id=scan.id,
            unit_key=key,
            path=f"{key}.py",
            start_line=index + 1,
            mapping_status="mapped",
            reconciler_version="v1",
            locator_version="l1",
            analysis_family="sql-injection",
        )
        session.add(unit)
        session.flush()
        finding = Finding(
            tool_run_id=run.id,
            result_index=index,
            rule_id="B608",
            message="m",
            file_path=f"{key}.py",
            start_line=index + 1,
            start_column=1,
            end_line=index + 1,
            end_column=5,
            evidence={"raw_id": f"bandit:0:{index}"},
        )
        session.add(finding)
        session.flush()
        session.add(UnitFinding(unit_id=unit.id, finding_id=finding.id, reconciler_version="v1"))
        evidence: dict[str, Any] = {"tools": ["bandit"]}
        if listed is not None:
            evidence["review_list"] = listed
        session.add(
            UnitAssessment(
                unit_id=unit.id,
                priority="U",
                disposition=disposition,
                review_list=listed["list"] if listed else None,
                decision_id="D00",
                reason="fixture",
                policy_id="p",
                policy_version="p1",
                policy_sha256="a" * 64,
                spec_sha256="b" * 64,
                rule_claims_version="v1",
                rule_claims_sha256="c" * 64,
                evidence=evidence,
            )
        )
    scan_id = scan.id
    session.commit()
    return str(scan_id)


MIXED: list[Row] = [
    ("a", "review", ON_LIST),
    ("b", "review", SEMGREP_ONLY),
    ("c", "review", RULE_D),
    ("d", "filtered", None),
    ("e", "out_of_scope", None),
]


def _family(client: TestClient, scan: str) -> dict[str, Any]:
    body = client.get(f"/api/v1/scans/{scan}").json()
    (family,) = body["families"]
    return family  # type: ignore[no-any-return]


def test_counts_unchanged_without_lists(client: TestClient, engine: Engine):
    rows: list[Row] = [
        ("a", "review", None),
        ("b", "review", None),
        ("c", "filtered", None),
        ("d", "out_of_scope", None),
    ]
    with Session(engine) as session:
        scan = _scan(session, rows)
    family = _family(client, scan)
    counts = {k: family[k] for k in ("units", "review", "filtered", "out_of_scope", "held")}
    assert counts == {"units": 4, "review": 2, "filtered": 1, "out_of_scope": 1, "held": 0}
    assert family["reference"] == 0
    (run,) = family["runs"]
    assert (run["units"], run["review"], run["reference"]) == (4, 2, 0)
    body = client.get(f"/api/v1/scans/{scan}").json()
    assert body["disposition_counts"] == {
        "review": 2,
        "filtered": 1,
        "out_of_scope": 1,
        "reference": 0,
    }
    # Units of an older scan (NULL column) stay on the review list.
    listed = client.get(f"/api/v1/scans/{scan}/units", params={"review_list": "review"}).json()
    assert listed["total"] == 2


def test_reference_units_counted_apart(client: TestClient, engine: Engine):
    with Session(engine) as session:
        scan = _scan(session, MIXED)
    family = _family(client, scan)
    assert family["units"] == 5
    assert family["review"] == 1
    assert family["reference"] == 2
    assert family["filtered"] == 1 and family["out_of_scope"] == 1
    (run,) = family["runs"]
    assert (run["units"], run["review"], run["reference"]) == (5, 1, 2)
    # The disposition counts keep what the disposition says: reference units are review units.
    body = client.get(f"/api/v1/scans/{scan}").json()
    # Reference units are counted as reference, not as review (as in the family counts).
    assert body["disposition_counts"] == {
        "review": 1,
        "filtered": 1,
        "out_of_scope": 1,
        "reference": 2,
    }


def test_filter_by_review_list(client: TestClient, engine: Engine):
    with Session(engine) as session:
        scan = _scan(session, [*MIXED, ("f", "review", None)])
    url = f"/api/v1/scans/{scan}/units"

    def keys(**query: str) -> list[str]:
        items = client.get(url, params=query).json()["items"]
        return sorted(item["unit_key"] for item in items)

    assert keys(review_list="reference") == ["b", "c"]
    # NULL column with disposition review stays on the list; filtered/out_of_scope never are.
    assert keys(review_list="review") == ["a", "f"]
    assert keys(review_list="reference", disposition="review") == ["b", "c"]
    assert keys(review_list="review", disposition="filtered") == []
    assert keys(review_list="reference", tool="bandit") == ["b", "c"]
    assert client.get(url, params={"review_list": "other"}).status_code == 422


def test_unit_projection_has_list_and_reason(client: TestClient, engine: Engine):
    with Session(engine) as session:
        scan = _scan(session, MIXED)
    items = client.get(f"/api/v1/scans/{scan}/units").json()["items"]
    by_key = {item["unit_key"]: item for item in items}
    assert by_key["a"]["review_list"] == ON_LIST
    assert by_key["b"]["review_list"] == SEMGREP_ONLY
    assert by_key["c"]["review_list"] == RULE_D
    assert by_key["d"]["review_list"] is None
    detail = client.get(f"/api/v1/scans/{scan}/units/{by_key['c']['id']}").json()
    assert detail["review_list"] == RULE_D
    report = client.get(f"/api/v1/scans/{scan}/report").json()
    (family,) = report["families"]
    assert (family["main_list"], family["reference"]) == (1, 2)
    assert report["stages"]["reference"] == 2


@pytest.mark.parametrize("stored", [None, "review"])
def test_unit_list_uses_column_over_evidence(client: TestClient, engine: Engine, stored):
    with Session(engine) as session:
        scan = _scan(session, [("a", "review", RULE_D)])
        assessment = session.scalars(select(UnitAssessment)).one()
        assessment.review_list = stored
        session.commit()
    expected = {**RULE_D, "list": stored} if stored else None
    (item,) = client.get(f"/api/v1/scans/{scan}/units").json()["items"]
    assert item["review_list"] == expected
    detail = client.get(f"/api/v1/scans/{scan}/units/{item['id']}").json()
    assert detail["review_list"] == expected
    counts = client.get(f"/api/v1/scans/{scan}").json()["disposition_counts"]
    assert counts["review"] == 1 and counts["reference"] == 0
    sarif = client.get(f"/api/v1/scans/{scan}/report.sarif").json()
    (run,) = sarif["runs"]
    (result,) = run["results"]
    triage = result["properties"]["securityTriage"]
    if stored is None:
        assert "reviewList" not in triage
    else:
        assert triage["reviewList"] == expected


def _migration():
    spec = importlib.util.spec_from_file_location("migration_0010", MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(engine: Engine, step: str) -> None:
    migration = _migration()
    with engine.begin() as connection:
        migration.op = Operations(MigrationContext.configure(connection))
        getattr(migration, step)()


def _columns(engine: Engine) -> set[str]:
    return {c["name"] for c in inspect(engine).get_columns("unit_assessments")}


def test_migration_0010_upgrade_and_downgrade(engine: Engine):
    migration = _migration()
    assert (migration.revision, migration.down_revision) == ("0010", "0009")
    with Session(engine) as session:
        _scan(session, MIXED)

    _run(engine, "downgrade")
    assert "review_list" not in _columns(engine)
    with engine.begin() as connection:
        assert connection.execute(text("SELECT count(*) FROM unit_assessments")).scalar() == 5

    _run(engine, "upgrade")
    assert "review_list" in _columns(engine)
    with engine.begin() as connection:
        # No stored row changes on upgrade: the column is empty for old rows.
        values = connection.execute(text("SELECT review_list FROM unit_assessments")).all()
        assert {value for (value,) in values} == {None}
    # The CHECK admits review, reference and NULL, nothing else.
    with Session(engine) as session:
        assessment = session.query(UnitAssessment).first()
        assert assessment is not None
        assessment.review_list = "bogus"
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()


def test_sarif_export_carries_the_list(client: TestClient, engine: Engine):
    with Session(engine) as session:
        scan = _scan(session, MIXED)
    sarif = client.get(f"/api/v1/scans/{scan}/report.sarif").json()
    triage = {
        result["properties"]["securityTriage"]["unitKey"]: result["properties"]["securityTriage"]
        for run in sarif["runs"]
        for result in run["results"]
    }
    assert triage["c"]["disposition"] == "review"
    assert triage["c"]["reviewList"] == RULE_D
    assert triage["b"]["reviewList"] == SEMGREP_ONLY
    assert triage["a"]["reviewList"] == ON_LIST
    assert "reviewList" not in triage["d"]


def test_free_text_reason_of_another_list_version_is_served(client: TestClient, engine: Engine):
    sentence = {
        "version": "evidence-list-v1",
        "list": "reference",
        "reason": "Bậc U: chưa có bằng chứng",
    }
    with Session(engine) as session:
        scan = _scan(session, [("a", "review", sentence)])
    (item,) = client.get(f"/api/v1/scans/{scan}/units").json()["items"]
    assert item["review_list"] == sentence


def test_compare_counts_new_reference_units(client: TestClient, engine: Engine):
    with Session(engine) as session:
        base = _scan(session, [("a", "review", ON_LIST)])
        snapshot_id = session.get_one(Scan, uuid.UUID(base)).snapshot_id
        scan = _scan(
            session, [("a", "review", ON_LIST), ("b", "review", SEMGREP_ONLY)], snapshot_id
        )
    (family,) = client.get(f"/api/v1/scans/{scan}/compare/{base}").json()["families"]
    assert family["new_reference"] == 1
    assert family["extra_review_items"] == 0
    (new,) = family["new"]
    assert new["review_list"] == "reference"
