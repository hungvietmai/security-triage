"""Decisions read the rows again under their lock, never the copy a request loaded earlier.

A request loads its records (the route's dependency) before it locks them. Another request may
change them in between; the decision must see that change, so the lock is taken with
`populate_existing`. Each test loads a record in one session, changes it in another, then asks
the first session to decide.
"""

from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.workflows.data_lifecycle import guard, service
from app.workflows.data_lifecycle import router as data_router
from app.workflows.data_lifecycle.exceptions import ProtectionLocked
from app.workflows.data_lifecycle.schemas import ItemRef, ProtectionUpdate
from tests.workflows.data_lifecycle.support import MemoryStore, seed_tree

NOW = datetime(2026, 12, 15, tzinfo=UTC)


def _set(engine: Engine, model: type[Any], ident: object, **values: object) -> None:
    """Another request changes the row and commits."""
    with Session(engine) as other:
        record: Any = other.get_one(model, ident)
        for name, value in values.items():
            setattr(record, name, value)
        other.commit()


def test_a_verdict_is_refused_for_a_scan_put_in_the_trash_after_it_was_loaded(
    engine: Engine, store: MemoryStore
) -> None:
    with Session(engine) as seeding:
        tree = seed_tree(seeding, store)
    with Session(engine) as session:
        scan = session.get_one(Scan, tree.scan_ids[0])
        assert scan.trashed_at is None
        _set(engine, Scan, scan.id, trashed_at=NOW)
        with pytest.raises(guard.RecordClosed, match="Lượt quét này đang ở Thùng rác"):
            guard.ensure_not_trashed(session, scan)


def test_a_retry_is_refused_for_a_scan_archived_after_it_was_loaded(
    engine: Engine, store: MemoryStore
) -> None:
    with Session(engine) as seeding:
        tree = seed_tree(seeding, store, statuses=("failed",))
    with Session(engine) as session:
        scan = session.get_one(Scan, tree.scan_ids[0])
        _set(engine, Scan, scan.id, archived_at=NOW)
        with pytest.raises(guard.RecordClosed, match="đang được lưu trữ"):
            guard.ensure_open_for_retry(session, scan)


def test_an_action_on_a_scan_sees_its_snapshot_put_in_the_trash_after_it_was_loaded(
    engine: Engine, store: MemoryStore
) -> None:
    with Session(engine) as seeding:
        tree = seed_tree(seeding, store)
    with Session(engine) as session:
        loaded = session.get_one(SourceSnapshot, tree.snapshot_ids[0])  # kept in the session
        assert loaded.trashed_at is None
        _set(engine, SourceSnapshot, tree.snapshot_ids[0], trashed_at=NOW)
        [target] = service.load_targets(
            session, [ItemRef(kind="scan", id=tree.scan_ids[0])], lock=True
        )
        assert target.parent_trashed() == "snapshot"
        service.assess(session, target, "restore")
        assert [blocker.code for blocker in target.blockers] == ["parent_in_trash"]


def test_a_user_protection_never_overwrites_a_research_protection_set_meanwhile(
    engine: Engine, store: MemoryStore
) -> None:
    with Session(engine) as seeding:
        tree = seed_tree(seeding, store)
    with Session(engine) as session:
        project = session.get_one(Project, tree.project_id)  # as the route's dependency does
        assert project.protection is None
        _set(
            engine,
            Project,
            tree.project_id,
            protection="research",
            protection_reason="đặt bởi người vận hành",
        )
        with pytest.raises(ProtectionLocked):
            data_router.set_protection(project, ProtectionUpdate(protection="user"), session)
    with Session(engine) as check:
        stored = check.get_one(Project, tree.project_id)
        assert (stored.protection, stored.protection_reason) == (
            "research",
            "đặt bởi người vận hành",
        )
