"""Migrations 0012 (review sheet) and 0013 (uploaded snapshots) on a database that holds data.

The test database is created at the current schema, taken back with each migration's own
downgrade, filled as the older revision stored it, and upgraded again: nothing stored changes.
"""

import importlib.util
import uuid
from pathlib import Path
from typing import Any

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import Engine, inspect, text
from sqlalchemy.exc import IntegrityError

VERSIONS = Path(__file__).resolve().parents[1] / "migrations/versions"


def _run(engine: Engine, name: str, step: str) -> None:
    spec = importlib.util.spec_from_file_location(name, VERSIONS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    migration: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    with engine.begin() as connection:
        migration.op = Operations(MigrationContext.configure(connection))
        getattr(migration, step)()


def _snapshot(engine: Engine, kind: str | None = "tofu") -> str:
    project, snapshot = uuid.uuid4().hex, uuid.uuid4().hex
    with engine.begin() as connection:
        connection.execute(
            text("INSERT INTO projects (id, name) VALUES (:id, 'p')"), {"id": project}
        )
        connection.execute(
            text(
                "INSERT INTO source_snapshots (id, project_id, bucket, object_key, status, "
                "provenance_kind) VALUES (:id, :project, 'b', 'k', 'ready', :kind)"
            ),
            {"id": snapshot, "project": project, "kind": kind},
        )
    return snapshot


def test_0013_round_trip_keeps_stored_snapshots(engine: Engine) -> None:
    upload = _snapshot(engine, "user_upload")
    _run(engine, "0013_snapshot_uploads", "downgrade")
    assert "upload_name" not in {c["name"] for c in inspect(engine).get_columns("source_snapshots")}
    with engine.connect() as connection:
        kind = connection.execute(
            text("SELECT provenance_kind FROM source_snapshots WHERE id = :id"), {"id": upload}
        ).scalar()
    assert kind is None  # the old constraint has no upload kind
    with pytest.raises(IntegrityError):
        _snapshot(engine, "user_upload")
    stored = _snapshot(engine, "tofu")
    _run(engine, "0013_snapshot_uploads", "upgrade")
    with engine.connect() as connection:
        row = connection.execute(
            text("SELECT provenance_kind, upload_name FROM source_snapshots WHERE id = :id"),
            {"id": stored},
        ).one()
    assert tuple(row) == ("tofu", None)
    _snapshot(engine, "user_upload")
    with pytest.raises(IntegrityError):
        _snapshot(engine, "anything_else")


def test_0012_round_trip_creates_and_drops_only_the_review_table(engine: Engine) -> None:
    _run(engine, "0012_unit_reviews", "downgrade")
    assert "unit_reviews" not in inspect(engine).get_table_names()
    _run(engine, "0012_unit_reviews", "upgrade")
    assert "unit_reviews" in inspect(engine).get_table_names()
    indexes = {index["name"] for index in inspect(engine).get_indexes("unit_reviews")}
    assert {"ix_unit_reviews_scan_id", "ix_unit_reviews_scan_unit_key"} <= indexes
