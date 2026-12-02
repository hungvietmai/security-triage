"""Migration 0011 (scan lifecycle) on a database that already holds scans: nothing is rewritten.

The test database is created at the current schema, taken back to revision 0010 with the
migration's own downgrade, filled as revision 0010 stored scans, and upgraded again.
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

MIGRATION = Path(__file__).resolve().parents[1] / "migrations/versions/0011_scan_lifecycle.py"
NEW_COLUMNS = {"claim_token", "worker", "lease_expires_at", "retry_of"}


def _run(engine: Engine, step: str) -> None:
    spec = importlib.util.spec_from_file_location("migration_0011", MIGRATION)
    assert spec is not None and spec.loader is not None
    migration: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    assert (migration.revision, migration.down_revision) == ("0011", "0010")
    with engine.begin() as connection:
        migration.op = Operations(MigrationContext.configure(connection))
        getattr(migration, step)()


def _columns(engine: Engine) -> set[str]:
    return {column["name"] for column in inspect(engine).get_columns("scans")}


def _insert_scan(engine: Engine, status: str) -> str:
    with engine.begin() as connection:
        project, snapshot, scan = (uuid.uuid4().hex for _ in range(3))
        connection.execute(
            text("INSERT INTO projects (id, name) VALUES (:id, 'p')"), {"id": project}
        )
        connection.execute(
            text(
                "INSERT INTO source_snapshots (id, project_id, bucket, object_key, status) "
                "VALUES (:id, :project, 'b', :key, 'ready')"
            ),
            {"id": snapshot, "project": project, "key": f"snapshots/{snapshot}.tgz"},
        )
        connection.execute(
            text(
                "INSERT INTO scans (id, snapshot_id, status, config, artifacts) "
                "VALUES (:id, :snapshot, :status, '{}', '{}')"
            ),
            {"id": scan, "snapshot": snapshot, "status": status},
        )
    return scan


def _status(engine: Engine, scan: str) -> str:
    with engine.connect() as connection:
        return str(
            connection.execute(
                text("SELECT status FROM scans WHERE id = :id"), {"id": scan}
            ).scalar_one()
        )


def test_upgrade_keeps_stored_scans_and_downgrade_turns_interrupted_into_failed(engine):
    _run(engine, "downgrade")
    assert not NEW_COLUMNS & _columns(engine)
    with pytest.raises(IntegrityError):
        _insert_scan(engine, "interrupted")
    completed = _insert_scan(engine, "completed")

    _run(engine, "upgrade")
    assert NEW_COLUMNS <= _columns(engine)
    assert _status(engine, completed) == "completed"
    interrupted = _insert_scan(engine, "interrupted")
    assert _status(engine, interrupted) == "interrupted"

    _run(engine, "downgrade")
    assert _status(engine, interrupted) == "failed"
    assert _status(engine, completed) == "completed"
    _run(engine, "upgrade")
