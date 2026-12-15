"""A request that writes while its project is put away or deleted permanently by another one.

The upload stores its archive before it records the snapshot, and the scan request loads its
project before it writes. When the project went to the trash and was deleted in between, the
answer is 404 naming what happened (never a 500), and an archive stored for nothing is removed.
"""

import io
import uuid
import zipfile
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, delete, func, select
from sqlalchemy.orm import Session

from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.workflows.data_lifecycle import guard
from app.workflows.scans import service as scan_service
from app.workflows.scans import task as scan_task
from app.workflows.scans import upload_router
from tests.workflows.data_lifecycle.support import BUCKET, MemoryStore

API = "/api/v1"
GONE = "Dự án không còn tồn tại"


def _zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr("app/main.py", "print('hi')\n")
    return buffer.getvalue()


def _project(client: TestClient, name: str = "Đang tải lên") -> str:
    response = client.post(f"{API}/projects", json={"name": name})
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


def _delete_project(engine: Engine, project_id: str) -> None:
    """Another request deletes the project permanently (its rows cascade)."""
    with Session(engine) as other:
        other.execute(delete(Project).where(Project.id == uuid.UUID(project_id)))
        other.commit()


def _archive_project(engine: Engine, project_id: str) -> None:
    with Session(engine) as other:
        project = other.get_one(Project, uuid.UUID(project_id))
        project.archived_at = datetime.now(UTC)
        other.commit()


class StoreThen(MemoryStore):
    """Stores the object, then lets another request act (as if it ran during the upload)."""

    def __init__(self, then: Any) -> None:
        super().__init__()
        self.then = then

    def put_object(self, **kwargs: Any) -> None:  # type: ignore[override]
        super().put_object(**kwargs)
        self.then()


def _snapshots(engine: Engine) -> int:
    with Session(engine) as session:
        return session.scalar(select(func.count()).select_from(SourceSnapshot)) or 0


@pytest.mark.parametrize(
    ("change", "status", "detail"),
    [
        (_delete_project, 404, GONE),
        (_archive_project, 409, "Dự án đang được lưu trữ"),
    ],
)
def test_an_upload_whose_project_is_put_away_meanwhile_leaves_no_archive(
    client: TestClient,
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    change: Any,
    status: int,
    detail: str,
) -> None:
    project_id = _project(client)
    store = StoreThen(lambda: change(engine, project_id))
    monkeypatch.setattr(upload_router, "get_s3_client", lambda: store)

    response = client.post(
        f"{API}/projects/{project_id}/snapshots",
        files={"file": ("src.zip", _zip(), "application/zip")},
    )

    assert response.status_code == status, response.text
    assert detail in response.json()["detail"]
    assert store.deleted and all(key.startswith("snapshots/") for _, key in store.deleted)
    assert store.keys(BUCKET) == set()  # the archive stored for nothing was removed
    assert _snapshots(engine) == 0


@pytest.fixture
def queued(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    sent: list[str] = []
    monkeypatch.setattr(scan_task.run_scan, "delay", sent.append)
    return sent


def test_a_scan_of_a_named_source_whose_project_is_deleted_meanwhile_answers_404(
    client: TestClient, engine: Engine, monkeypatch: pytest.MonkeyPatch, queued: list[str]
) -> None:
    project_id = _project(client)
    fields = scan_service._snapshot_fields

    def deleted_meanwhile(source: Any) -> dict[str, Any]:
        _delete_project(engine, project_id)
        return fields(source)

    monkeypatch.setattr(scan_service, "_snapshot_fields", deleted_meanwhile)
    response = client.post(
        f"{API}/projects/{project_id}/scans",
        json={"source": {"kind": "npm", "package": "demo", "version": "1.0.0"}},
    )

    assert response.status_code == 404, response.text
    assert GONE in response.json()["detail"]
    assert queued == [] and _snapshots(engine) == 0


def test_a_scan_of_a_held_snapshot_whose_project_is_deleted_meanwhile_answers_404(
    client: TestClient, engine: Engine, monkeypatch: pytest.MonkeyPatch, queued: list[str]
) -> None:
    project_id = _project(client)
    with Session(engine) as session:
        snapshot = SourceSnapshot(
            project_id=uuid.UUID(project_id),
            bucket=BUCKET,
            object_key="snapshots/x.tgz",
            source_kind="upload",
            sha256="0" * 64,
            status="ready",
        )
        session.add(snapshot)
        session.commit()
        snapshot_id = str(snapshot.id)
    held = scan_service._held_snapshot

    def deleted_meanwhile(*args: Any) -> SourceSnapshot:
        found = held(*args)
        _delete_project(engine, project_id)
        return found

    monkeypatch.setattr(scan_service, "_held_snapshot", deleted_meanwhile)
    response = client.post(
        f"{API}/projects/{project_id}/scans",
        json={"source": {"kind": "snapshot", "snapshot_id": snapshot_id}},
    )

    assert response.status_code == 404, response.text
    assert GONE in response.json()["detail"]
    assert queued == []


def test_a_retry_of_a_scan_whose_project_was_deleted_meanwhile_is_refused_with_404(
    engine: Engine, client: TestClient
) -> None:
    """The route loaded the failed scan; the project went to the trash and was deleted before the
    retry was written. The retry answers RecordGone (404), never a missing-row error."""
    project_id = _project(client)
    with Session(engine) as seeding:
        snapshot = SourceSnapshot(
            project_id=uuid.UUID(project_id),
            bucket=BUCKET,
            object_key="snapshots/r.tgz",
            source_kind="upload",
            sha256="0" * 64,
            status="ready",
        )
        seeding.add(snapshot)
        seeding.flush()
        failed = Scan(snapshot_id=snapshot.id, config={"profile": None}, status="failed")
        seeding.add(failed)
        seeding.commit()
        scan_id = failed.id
    with Session(engine) as session:
        scan = session.get_one(Scan, scan_id)  # as the route's dependency does
        _delete_project(engine, project_id)
        with pytest.raises(guard.RecordGone, match="không còn tồn tại"):
            scan_service.retry_scan(session, scan)
