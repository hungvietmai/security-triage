"""`python -m scripts.protect_project`: the operator marks a project as research data.

Only this command sets the research protection after migration 0014 (the API sets and removes
only a user protection). It refuses a project in the trash and an empty reason; once set, the
project and everything in it are refused the trash and deletion, and the API cannot remove it.
"""

import uuid
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.features.projects.models import Project
from scripts import protect_project
from tests.workflows.data_lifecycle.support import MemoryStore, seed_tree

API = "/api/v1"


def run(engine: Engine, *argv: str) -> int:
    return protect_project.main(list(argv), session_factory=lambda: Session(engine))


def test_a_measurement_project_is_marked_research_and_then_kept(
    client: TestClient,
    engine: Engine,
    session: Session,
    store: MemoryStore,
    capsys: pytest.CaptureFixture[str],
) -> None:
    tree = seed_tree(session, store, name="Vòng đo H10", protection="user")
    reason = "Vòng đo H10, 2026-12-20"

    assert run(engine, "--research", str(tree.project_id), "--reason", f"  {reason} ") == 0
    out = capsys.readouterr().out
    assert "Vòng đo H10" in out and "user (thử nghiệm) -> research (Vòng đo H10, 2026-12-20)" in out
    session.expire_all()
    project = session.get_one(Project, tree.project_id)
    assert (project.protection, project.protection_reason) == ("research", reason)

    # The API can neither remove it nor trash anything in it.
    removed = client.put(
        f"{API}/projects/{tree.project_id}/protection",
        json={"protection": None, "confirm_removal": True},
    )
    assert removed.status_code == 409
    assert client.post(f"{API}/data/scans/{tree.scan_ids[0]}/trash").status_code == 409

    assert run(engine, "--list") == 0
    listed = capsys.readouterr().out
    assert f"research  active      {tree.project_id}  Vòng đo H10 ({reason})" in listed
    assert "Tổng: 1 dự án; research 1, user 0, không bảo vệ 0" in listed


def test_the_command_refuses_a_project_in_the_trash_an_unknown_one_and_no_reason(
    engine: Engine, session: Session, store: MemoryStore, capsys: pytest.CaptureFixture[str]
) -> None:
    tree = seed_tree(session, store)
    session.get_one(Project, tree.project_id).trashed_at = datetime.now(UTC)
    session.commit()

    assert run(engine, "--research", str(tree.project_id), "--reason", "x") == 1
    assert "đang ở Thùng rác" in capsys.readouterr().err
    assert run(engine, "--research", str(uuid.uuid4()), "--reason", "x") == 2
    for argv in (
        ["--research", str(tree.project_id)],
        ["--research", str(tree.project_id), "--reason", "   "],
        ["--research", str(tree.project_id), "--reason", "x" * 501],
        ["--research", "not-an-id", "--reason", "x"],
        [],
    ):
        with pytest.raises(SystemExit) as stopped:
            run(engine, *argv)
        assert stopped.value.code == 2
    session.expire_all()
    assert session.get_one(Project, tree.project_id).protection is None
