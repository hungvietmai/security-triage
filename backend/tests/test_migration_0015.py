"""Migration 0015 (delayed removals in the storage deletion outbox) on a database that holds data.

A downgrade drops `not_before` and keeps every recorded removal; the upgrade adds it back empty,
so the removals recorded before it are due at once, as they were.
"""

import importlib.util
import uuid
from pathlib import Path
from typing import Any

from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import Engine, inspect, text

VERSIONS = Path(__file__).resolve().parents[1] / "migrations/versions"


def _run(engine: Engine, step: str) -> None:
    spec = importlib.util.spec_from_file_location(
        "m0015", VERSIONS / "0015_storage_deletion_delay.py"
    )
    assert spec is not None and spec.loader is not None
    migration: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    with engine.begin() as connection:
        migration.op = Operations(MigrationContext.configure(connection))
        getattr(migration, step)()


def _columns(engine: Engine) -> set[str]:
    return {column["name"] for column in inspect(engine).get_columns("storage_deletions")}


def test_0015_round_trip_keeps_recorded_removals(engine: Engine) -> None:
    ident = uuid.uuid4().hex
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO storage_deletions (id, bucket, key, kind, origin, attempts) "
                "VALUES (:id, 'sources', 'scans/x/', 'prefix', 'scan x', 0)"
            ),
            {"id": ident},
        )
    _run(engine, "downgrade")
    assert "not_before" not in _columns(engine)
    _run(engine, "upgrade")
    assert "not_before" in _columns(engine)
    with engine.connect() as connection:
        row = connection.execute(
            text("SELECT key, not_before FROM storage_deletions WHERE id = :id"), {"id": ident}
        ).one()
    assert tuple(row) == ("scans/x/", None)
