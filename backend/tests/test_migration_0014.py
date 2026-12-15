"""Migration 0014 (data management) on a database that holds data.

Every project stored before it is research data and gets protection 'research' with its reason,
except the projects the end-to-end suites made (their names contain "E2E", case-sensitive). Nothing
else stored changes; a downgrade removes the states, the protection and the outbox.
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
REASON = "Dữ liệu có trước ngày 15/12/2026 — hồ sơ thực nghiệm của đề án"


def _run(engine: Engine, step: str) -> None:
    spec = importlib.util.spec_from_file_location("m0014", VERSIONS / "0014_data_lifecycle.py")
    assert spec is not None and spec.loader is not None
    migration: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    sqlite = engine.dialect.name == "sqlite"
    if sqlite:
        # SQLite rebuilds a table to change its constraints; with foreign keys enforced, dropping
        # the old table would cascade to the rows that reference it (as Alembic documents).
        # PostgreSQL alters the table in place and keeps them enforced.
        with engine.connect() as connection:
            connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
    try:
        with engine.begin() as connection:
            migration.op = Operations(MigrationContext.configure(connection))
            getattr(migration, step)()
    finally:
        if sqlite:
            with engine.connect() as connection:
                connection.exec_driver_sql("PRAGMA foreign_keys=ON")


def _project(engine: Engine, name: str) -> str:
    ident = uuid.uuid4().hex
    with engine.begin() as connection:
        connection.execute(
            text("INSERT INTO projects (id, name) VALUES (:id, :name)"), {"id": ident, "name": name}
        )
        snapshot = uuid.uuid4().hex
        connection.execute(
            text(
                "INSERT INTO source_snapshots (id, project_id, bucket, object_key, status) "
                "VALUES (:id, :project, 'b', :key, 'ready')"
            ),
            {"id": snapshot, "project": ident, "key": f"snapshots/{snapshot}.tgz"},
        )
        connection.execute(
            text(
                "INSERT INTO scans (id, snapshot_id, status, config, artifacts) "
                "VALUES (:id, :snapshot, 'completed', '{}', '{}')"
            ),
            {"id": uuid.uuid4().hex, "snapshot": snapshot},
        )
    return ident


def _protection(engine: Engine) -> dict[str, tuple[str | None, str | None]]:
    with engine.connect() as connection:
        rows = connection.execute(text("SELECT name, protection, protection_reason FROM projects"))
        return {row.name: (row.protection, row.protection_reason) for row in rows}


def test_0014_protects_every_existing_project_except_the_end_to_end_ones(engine: Engine) -> None:
    _run(engine, "downgrade")
    columns = {c["name"] for c in inspect(engine).get_columns("projects")}
    assert not {"protection", "archived_at", "trashed_at"} & columns
    assert "storage_deletions" not in inspect(engine).get_table_names()
    names = [
        "CWE-78 held-out H3",
        "Đề án — mẫu tải lên",
        "E2E tải lên 2026-12-14T10:00:00.000Z",
        "Đa CWE v0.9 E2E 2026-11-20T08:00:00.000Z",
        "CWE-22 v0.18 JS E2E 2026-11-23T08:00:00.000Z",
        "e2e viết thường",  # not the suites' marker: protected like any other
    ]
    for name in names:
        _project(engine, name)

    _run(engine, "upgrade")
    assert _protection(engine) == {
        "CWE-78 held-out H3": ("research", REASON),
        "Đề án — mẫu tải lên": ("research", REASON),
        "E2E tải lên 2026-12-14T10:00:00.000Z": (None, None),
        "Đa CWE v0.9 E2E 2026-11-20T08:00:00.000Z": (None, None),
        "CWE-22 v0.18 JS E2E 2026-11-23T08:00:00.000Z": (None, None),
        "e2e viết thường": ("research", REASON),
    }
    with engine.connect() as connection:
        for table in ("projects", "source_snapshots", "scans"):
            states = connection.execute(
                text(f"SELECT archived_at, trashed_at FROM {table}")  # noqa: S608 (fixed names)
            ).all()
            assert states and all(tuple(row) == (None, None) for row in states)
        assert connection.execute(text("SELECT count(*) FROM storage_deletions")).scalar() == 0
    # The constraints hold: no other protection, and protected data is never in the trash.
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(text("UPDATE projects SET protection = 'other'"))
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(
            text("UPDATE projects SET trashed_at = CURRENT_TIMESTAMP WHERE protection = 'research'")
        )
    with engine.begin() as connection:
        changed = connection.execute(
            text("UPDATE projects SET trashed_at = CURRENT_TIMESTAMP WHERE protection IS NULL")
        )
        assert changed.rowcount == 3


def test_0014_round_trip_keeps_every_stored_row(engine: Engine) -> None:
    kept = _project(engine, "Dự án")
    _run(engine, "downgrade")
    _run(engine, "upgrade")
    _run(engine, "downgrade")
    with engine.connect() as connection:
        assert connection.execute(text("SELECT count(*) FROM projects")).scalar() == 1
        assert connection.execute(text("SELECT count(*) FROM scans")).scalar() == 1
        assert (
            connection.execute(
                text("SELECT name FROM projects WHERE id = :id"), {"id": kept}
            ).scalar()
            == "Dự án"
        )
    _run(engine, "upgrade")
    assert _protection(engine) == {"Dự án": ("research", REASON)}
