"""Scan lifecycle around the analysis (audit E, D1/D3): every scan ends, and ends honestly.

A worker that dies or restarts mid-scan, a lease that runs out, a scan that waits for a worker
that never comes, the processing time limit, cancellation and retry, and a stale process that
comes back late: each ends in its own terminal state, and nothing is written by an attempt that
no longer holds its scan.
"""

import hashlib
import os
import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from celery.exceptions import SoftTimeLimitExceeded
from fastapi.testclient import TestClient
from kombu.exceptions import OperationalError as BrokerOperationalError
from sqlalchemy import Engine, create_engine, func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import Base
from app.features.projects.models import Project
from app.features.scans.models import Scan, ToolRun
from app.features.sources.models import SourceSnapshot
from app.features.triage.models import LocationUnit
from app.scanners.pipeline import PipelineResult
from app.workflows.scans import lifecycle
from app.workflows.scans import task as scan_task
from app.workflows.scans.exceptions import ScanClaimLost
from app.workflows.scans.persist import claim_scan, mark_scan_failed, persist_scan_result
from tests.workflows.scans.fakes import PYTHON_SOURCE, FakeStorage, fake_pipeline, make_archive

NODE = "celery@worker-a"
SETTINGS = get_settings()


@pytest.fixture
def storage() -> FakeStorage:
    return FakeStorage()


@pytest.fixture
def make_scan(engine: Engine, storage: FakeStorage) -> Callable[..., uuid.UUID]:
    def make(*, status: str = "queued", created_at: datetime | None = None) -> uuid.UUID:
        archive = make_archive({"app.py": PYTHON_SOURCE})
        storage.objects[("sources", "snapshots/s.tgz")] = archive
        with Session(engine) as session:
            project = Project(name="Lifecycle")
            session.add(project)
            session.flush()
            snapshot = SourceSnapshot(
                project_id=project.id,
                bucket="sources",
                object_key="snapshots/s.tgz",
                sha256=hashlib.sha256(archive).hexdigest(),
                status="ready",
            )
            session.add(snapshot)
            session.flush()
            scan = Scan(snapshot_id=snapshot.id, config={"profile": None}, status=status)
            if created_at is not None:
                scan.created_at = created_at
            session.add(scan)
            session.commit()
            return scan.id

    return make


def _scan(engine: Engine, scan_id: uuid.UUID) -> Scan:
    with Session(engine, expire_on_commit=False) as session:
        return session.get_one(Scan, scan_id)


def _count(engine: Engine, model: type[Any], scan_id: uuid.UUID) -> int:
    with Session(engine) as session:
        column = model.scan_id
        return session.scalar(select(func.count()).where(column == scan_id)) or 0


def _execute(engine: Engine, storage: FakeStorage, scan_id: uuid.UUID, **kwargs: Any) -> str:
    return scan_task.execute_scan(
        scan_id,
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=kwargs.pop("run_pipeline_fn", fake_pipeline()),
        **kwargs,
    )


def _claim(engine: Engine, scan_id: uuid.UUID, *, at: datetime, worker: str = NODE) -> uuid.UUID:
    with Session(engine) as session:
        claim = claim_scan(session, scan_id, now=at, worker=worker, lease_seconds=180)
    assert claim is not None
    return claim


def _reconcile(engine: Engine, now: datetime, **kwargs: Any) -> lifecycle.Reconciled:
    with Session(engine) as session:
        return lifecycle.reconcile(session, now=now, settings=SETTINGS, **kwargs)


# --- a worker that dies or restarts -----------------------------------------------------------


def test_a_restarted_worker_interrupts_at_once_the_scans_it_held_before(engine, make_scan):
    boot = datetime.now(UTC)
    held = make_scan()
    _claim(engine, held, at=boot - timedelta(seconds=20))
    newer = make_scan()  # claimed by the same node after it started: it runs now
    _claim(engine, newer, at=boot + timedelta(seconds=1))
    other = make_scan()  # another node's scan
    _claim(engine, other, at=boot - timedelta(seconds=20), worker="celery@worker-b")

    done = _reconcile(engine, boot + timedelta(seconds=5), restarted_worker=NODE, restarted_at=boot)

    assert done.interrupted == [held]
    scan = _scan(engine, held)
    assert scan.status == "interrupted" and scan.finished_at is not None
    assert scan.error_message == lifecycle.WORKER_RESTARTED.format(worker=NODE)
    assert "did not complete" in scan.error_message and "no result" in scan.error_message
    assert _scan(engine, newer).status == "running"
    assert _scan(engine, other).status == "running"


def test_on_worker_start_reconciles_and_removes_old_work_folders(
    engine, make_scan, tmp_path, monkeypatch
):
    boot = datetime.now(UTC)
    held = make_scan()
    _claim(engine, held, at=boot - timedelta(seconds=30))
    old = tmp_path / f"scan-{held}-old"
    old.mkdir()
    (old / "codeql-db").write_text("x", encoding="utf-8")
    monkeypatch.setattr(lifecycle, "_registry_reader", lambda settings: lambda: boot)
    later = boot + timedelta(seconds=60)
    current = tmp_path / "scan-current"
    current.mkdir()
    os.utime(old, (boot.timestamp() - 60, boot.timestamp() - 60))
    os.utime(current, (later.timestamp(), later.timestamp()))

    done = lifecycle.on_worker_start(
        NODE, boot, SETTINGS, session_factory=lambda: Session(engine), workdirs=tmp_path
    )

    assert done.interrupted == [held]
    assert not old.exists() and current.exists()


def test_an_expired_lease_interrupts_the_scan_and_a_renewed_one_does_not(engine, make_scan):
    start = datetime.now(UTC)
    lost = make_scan()
    _claim(engine, lost, at=start)
    alive = make_scan()
    claim = _claim(engine, alive, at=start)
    keeper = lifecycle.LeaseKeeper(
        lambda: Session(engine),
        alive,
        claim,
        heartbeat_seconds=30,
        lease_seconds=180,
        clock=lambda: start + timedelta(seconds=150),
    )
    assert keeper.renew() is True  # lease of `alive` now ends at start + 330 s

    done = _reconcile(engine, start + timedelta(seconds=200))

    assert done.interrupted == [lost]
    assert _scan(engine, lost).error_message == lifecycle.LEASE_EXPIRED.format(seconds=180)
    assert _scan(engine, alive).status == "running"


def test_a_lease_is_renewed_while_the_scan_runs(tmp_path, monkeypatch, storage):
    # A file database: the lease thread and the scan use connections of their own, as in
    # production (the shared in-memory database cannot be written from two threads).
    engine = create_engine(f"sqlite:///{tmp_path / 'lease.db'}")
    Base.metadata.create_all(engine)
    archive = make_archive({"app.py": PYTHON_SOURCE})
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name="Lease")
        session.add(project)
        session.flush()
        snapshot = SourceSnapshot(
            project_id=project.id,
            bucket="sources",
            object_key="snapshots/s.tgz",
            sha256=hashlib.sha256(archive).hexdigest(),
            status="ready",
        )
        session.add(snapshot)
        session.flush()
        scan = Scan(snapshot_id=snapshot.id, config={})
        session.add(scan)
        session.commit()
        scan_id = scan.id
    fast = SETTINGS.model_copy(update={"scan_heartbeat_seconds": 0.05, "scan_lease_seconds": 1})
    monkeypatch.setattr(scan_task, "get_settings", lambda: fast)
    seen: list[datetime | None] = []
    inner = fake_pipeline()

    def slow(**kwargs: Any) -> PipelineResult:
        import time

        with Session(engine) as session:
            first = session.get_one(Scan, scan_id).lease_expires_at
        time.sleep(0.4)
        with Session(engine) as session:
            seen.extend([first, session.get_one(Scan, scan_id).lease_expires_at])
        return inner(**kwargs)

    assert _execute(engine, storage, scan_id, run_pipeline_fn=slow) == "completed"
    assert seen[0] is not None and seen[1] is not None and seen[1] > seen[0]
    with Session(engine) as session:
        assert session.get_one(Scan, scan_id).lease_expires_at is None  # finished: no lease
    engine.dispose()


def test_an_infrastructure_retry_extends_the_lease_over_its_wait(engine, storage, make_scan):
    def storage_down(**_: Any) -> PipelineResult:
        raise ConnectionError("object storage unavailable")

    scan_id = make_scan()
    before = datetime.now(UTC)
    with pytest.raises(ConnectionError):
        _execute(engine, storage, scan_id, run_pipeline_fn=storage_down, retry_countdown=120)
    scan = _scan(engine, scan_id)
    assert scan.status == "running"
    assert scan.lease_expires_at is not None
    lease_end = scan.lease_expires_at.replace(tzinfo=scan.lease_expires_at.tzinfo or UTC)
    assert lease_end >= before + timedelta(seconds=120 + SETTINGS.scan_lease_seconds - 5)


def test_the_last_infrastructure_error_fails_the_scan_it_still_holds(engine, storage, make_scan):
    def storage_down(**_: Any) -> PipelineResult:
        raise ConnectionError("object storage unavailable")

    scan_id = make_scan()
    with pytest.raises(ConnectionError):
        _execute(engine, storage, scan_id, run_pipeline_fn=storage_down, retry_countdown=None)
    scan = _scan(engine, scan_id)
    assert scan.status == "failed"
    assert scan.error_message is not None and "after retries" in scan.error_message


# --- queued scans ------------------------------------------------------------------------------


def test_a_queued_scan_fails_when_no_worker_was_seen_while_it_waited(engine, make_scan):
    now = datetime.now(UTC)
    grace = SETTINGS.scan_queue_worker_grace_seconds
    waiting = make_scan(created_at=now - timedelta(seconds=grace + 60))
    fresh = make_scan(created_at=now - timedelta(seconds=30))

    # A worker was alive a moment ago: the scan only waits its turn.
    seen = _reconcile(
        engine, now, worker_last_seen=now - timedelta(seconds=10), registry_available=True
    )
    assert seen.failed == [] and _scan(engine, waiting).status == "queued"
    # The registry could not be read: nothing is decided on worker liveness.
    assert _reconcile(engine, now, registry_available=False).failed == []

    gone = _reconcile(
        engine, now, worker_last_seen=now - timedelta(seconds=grace + 5), registry_available=True
    )
    assert gone.failed == [waiting]
    scan = _scan(engine, waiting)
    assert scan.status == "failed"
    assert scan.error_message == lifecycle.NO_WORKER.format(seconds=grace)
    assert _scan(engine, fresh).status == "queued"


def test_every_queued_scan_ends_after_the_queue_timeout(engine, make_scan):
    now = datetime.now(UTC)
    timeout = SETTINGS.scan_queue_timeout_seconds
    old = make_scan(created_at=now - timedelta(seconds=timeout + 1))
    done = _reconcile(engine, now, worker_last_seen=now, registry_available=True)
    assert done.failed == [old]
    assert _scan(engine, old).error_message == lifecycle.QUEUE_TIMEOUT.format(seconds=timeout)


def test_reconcile_now_reads_the_registry_and_survives_its_failure(engine, make_scan):
    now = datetime.now(UTC)
    grace = SETTINGS.scan_queue_worker_grace_seconds
    waiting = make_scan(created_at=now - timedelta(seconds=grace + 60))

    def broken() -> datetime | None:
        raise ConnectionError("redis down")

    kept = lifecycle.reconcile_now(
        lambda: Session(engine), SETTINGS, registry=broken, clock=lambda: now
    )
    assert kept.failed == []
    ended = lifecycle.reconcile_now(
        lambda: Session(engine), SETTINGS, registry=lambda: None, clock=lambda: now
    )
    assert ended.failed == [waiting]


def test_the_api_reconciler_runs_until_stopped():
    import threading

    ran = threading.Event()
    reconciler = lifecycle.Reconciler(ran.set, interval=0.01).start()
    assert ran.wait(5)
    reconciler.stop()
    assert (
        lifecycle.start_api_reconciler(
            SETTINGS.model_copy(update={"scan_reconcile_interval_seconds": 0})
        )
        is None
    )


# --- the processing time limit -----------------------------------------------------------------


def test_the_processing_time_limit_interrupts_the_scan(engine, storage, make_scan):
    def too_long(**_: Any) -> PipelineResult:
        raise SoftTimeLimitExceeded()

    scan_id = make_scan()
    assert _execute(engine, storage, scan_id, run_pipeline_fn=too_long) == "interrupted"
    scan = _scan(engine, scan_id)
    assert scan.status == "interrupted"
    assert scan.error_message == lifecycle.TIME_LIMIT.format(seconds=scan_task.SOFT_TIME_LIMIT)
    assert _count(engine, ToolRun, scan_id) == 0


# --- a stale process that comes back late ------------------------------------------------------


def test_a_worker_that_comes_back_after_cancel_writes_nothing(
    client: TestClient, engine, storage, make_scan
):
    scan_id = make_scan()
    inner = fake_pipeline()

    def cancelled_meanwhile(**kwargs: Any) -> PipelineResult:
        # The user cancels while the tools run; the tools then finish normally.
        response = client.post(f"/api/v1/scans/{scan_id}/cancel")
        assert response.status_code == 200 and response.json()["status"] == "cancelled"
        return inner(**kwargs)

    assert _execute(engine, storage, scan_id, run_pipeline_fn=cancelled_meanwhile) == "discarded"
    scan = _scan(engine, scan_id)
    assert scan.status == "cancelled"
    assert scan.error_message == lifecycle.CANCELLED
    assert _count(engine, ToolRun, scan_id) == 0 and _count(engine, LocationUnit, scan_id) == 0
    # No artifact of the late attempt reached the object store.
    assert not [key for _, key in storage.objects if key.startswith(f"scans/{scan_id}/")]


def test_an_old_attempt_cannot_overwrite_the_result_of_the_attempt_that_claimed_again(
    engine, storage, make_scan
):
    scan_id = make_scan()
    inner = fake_pipeline()

    def redelivered_meanwhile(**kwargs: Any) -> PipelineResult:
        # The message is delivered again and another attempt claims the running scan.
        _claim(engine, scan_id, at=datetime.now(UTC), worker="celery@worker-b")
        return inner(**kwargs)

    assert _execute(engine, storage, scan_id, run_pipeline_fn=redelivered_meanwhile) == "discarded"
    assert _scan(engine, scan_id).status == "running"  # held by the new attempt
    assert _count(engine, ToolRun, scan_id) == 0

    # The new attempt runs to its end; the old one's late failure report changes nothing.
    assert _execute(engine, storage, scan_id) == "completed"
    with Session(engine) as session:
        assert not mark_scan_failed(
            session, scan_id, "late failure", now=datetime.now(UTC), claim=uuid.uuid4()
        )
    scan = _scan(engine, scan_id)
    assert scan.status == "completed" and scan.error_message is None
    assert _count(engine, ToolRun, scan_id) > 0


def test_an_interrupted_scan_refuses_the_result_of_its_old_worker(engine, make_scan):
    boot = datetime.now(UTC)
    scan_id = make_scan()
    claim = _claim(engine, scan_id, at=boot - timedelta(seconds=60))
    _reconcile(engine, boot, restarted_worker=NODE, restarted_at=boot)

    with Session(engine) as session, pytest.raises(ScanClaimLost):
        persist_scan_result(session, scan_id, None, now=boot, claim=claim)  # type: ignore[arg-type]
    with Session(engine) as session:
        assert not mark_scan_failed(session, scan_id, "late", now=boot, claim=claim)
    assert _scan(engine, scan_id).status == "interrupted"


def test_a_finished_scan_is_not_claimed_again_by_a_late_delivery(engine, storage, make_scan):
    scan_id = make_scan()
    assert _execute(engine, storage, scan_id) == "completed"
    runs = _count(engine, ToolRun, scan_id)
    assert _execute(engine, storage, scan_id) == "skipped"
    assert _count(engine, ToolRun, scan_id) == runs


def test_fenced_storage_reads_freely_and_writes_only_while_held(engine, storage, make_scan):
    scan_id = make_scan()
    claim = _claim(engine, scan_id, at=datetime.now(UTC))
    fenced = lifecycle.FencedStorage(storage, lambda: Session(engine), scan_id, claim)
    fenced.put_object(Bucket="b", Key="k", Body=b"1")
    assert fenced.get_object(Bucket="b", Key="k")["Body"].read() == b"1"
    with Session(engine) as session:
        mark_scan_failed(session, scan_id, "stopped", now=datetime.now(UTC))
    with pytest.raises(ScanClaimLost):
        fenced.put_object(Bucket="b", Key="k", Body=b"2")
    assert storage.objects[("b", "k")] == b"1"


# --- the API: cancel, retry, and a queue that cannot be reached --------------------------------


@pytest.fixture
def queued(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    sent: list[str] = []
    monkeypatch.setattr(scan_task.run_scan, "delay", sent.append)
    return sent


@pytest.fixture
def project_id(client: TestClient) -> str:
    return str(client.post("/api/v1/projects", json={"name": "Lifecycle"}).json()["id"])


NPM = {"source": {"kind": "npm", "package": "demo", "version": "1.0.0"}}


def test_cancel_ends_a_queued_or_running_scan_and_refuses_a_finished_one(
    client, engine, project_id, queued
):
    scan_id = client.post(f"/api/v1/projects/{project_id}/scans", json=NPM).json()["scan_id"]
    response = client.post(f"/api/v1/scans/{scan_id}/cancel")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "cancelled" and body["error_message"] == lifecycle.CANCELLED
    assert body["finished_at"] is not None

    again = client.post(f"/api/v1/scans/{scan_id}/cancel")
    assert again.status_code == 409
    assert again.json() == {
        "detail": "Only a queued or running scan can be cancelled; this one is cancelled"
    }
    assert client.post(f"/api/v1/scans/{uuid.uuid4()}/cancel").status_code == 404
    # The message still in the queue finds a cancelled scan and does nothing.
    assert (
        scan_task.execute_scan(uuid.UUID(scan_id), session_factory=lambda: Session(engine))
        == "skipped"
    )


def test_retry_starts_a_new_scan_once_and_links_both(client, engine, project_id, queued):
    scan_id = client.post(f"/api/v1/projects/{project_id}/scans", json=NPM).json()["scan_id"]
    assert client.post(f"/api/v1/scans/{scan_id}/retry").status_code == 409  # still queued
    client.post(f"/api/v1/scans/{scan_id}/cancel")

    first = client.post(f"/api/v1/scans/{scan_id}/retry")
    second = client.post(f"/api/v1/scans/{scan_id}/retry")
    assert first.status_code == second.status_code == 202
    retry_id = first.json()["scan_id"]
    assert second.json()["scan_id"] == retry_id != scan_id
    assert first.json()["status"] == "queued"
    assert queued == [scan_id, retry_id]  # queued once, never twice

    original = client.get(f"/api/v1/scans/{scan_id}").json()
    retry = client.get(f"/api/v1/scans/{retry_id}").json()
    assert original["status"] == "cancelled" and original["retried_by"] == retry_id
    assert retry["retry_of"] == scan_id and retry["profile"] == original["profile"]
    assert retry["snapshot"]["id"] == original["snapshot"]["id"]
    with Session(engine) as session:
        assert session.scalar(select(func.count()).select_from(Scan)) == 2


def test_a_scan_is_not_queued_and_fails_with_the_cause_when_redis_is_down(
    client, engine, project_id, monkeypatch
):
    def broker_down(_: str) -> None:
        raise BrokerOperationalError("Error 111 connecting to redis:6379. Connection refused.")

    monkeypatch.setattr(scan_task.run_scan, "delay", broker_down)
    response = client.post(f"/api/v1/projects/{project_id}/scans", json=NPM)

    assert response.status_code == 503
    detail = response.json()["detail"]
    assert "queue (Redis) is unavailable" in detail
    with Session(engine) as session:
        scan = session.scalars(select(Scan)).one()
        assert scan.status == "failed"
        assert scan.error_message is not None
        assert scan.error_message.startswith(
            "Not queued: the scan queue (Redis) could not be reached"
        )
        assert str(scan.id) in detail
        assert session.scalar(select(func.count()).where(Scan.status == "queued")) == 0

    # Retrying while Redis is still down fails the same way; once it is back the retry queues.
    assert client.post(f"/api/v1/scans/{scan.id}/retry").status_code == 503
    sent: list[str] = []
    monkeypatch.setattr(scan_task.run_scan, "delay", sent.append)
    failed_retry = client.get(f"/api/v1/scans/{scan.id}").json()["retried_by"]
    accepted = client.post(f"/api/v1/scans/{failed_retry}/retry")
    assert accepted.status_code == 202 and sent == [accepted.json()["scan_id"]]


def test_a_submit_does_not_wait_for_a_queue_that_does_not_answer(
    client, engine, project_id, monkeypatch
):
    """The broker client may spend many seconds on failed connection attempts (D3)."""
    release = threading.Event()
    late: list[str] = []

    def hangs(scan_id: str) -> None:
        release.wait(30)
        late.append(scan_id)

    monkeypatch.setattr(scan_task.run_scan, "delay", hangs)
    # The settings object the request reads now (another test may have rebuilt the cached one).
    monkeypatch.setattr(get_settings(), "scan_enqueue_timeout_seconds", 0.2)
    started = time.monotonic()
    response = client.post(f"/api/v1/projects/{project_id}/scans", json=NPM)
    waited = time.monotonic() - started

    assert response.status_code == 503 and waited < 3
    with Session(engine) as session:
        scan = session.scalars(select(Scan)).one()
        assert scan.status == "failed" and scan.error_message is not None
        assert "no answer from the queue within 0.2 s" in scan.error_message

    # The abandoned attempt delivers its message late: the failed scan is not claimable.
    release.set()
    for _ in range(100):
        if late:
            break
        time.sleep(0.05)
    assert late == [str(scan.id)]
    with Session(engine) as session:
        assert claim_scan(session, scan.id, now=datetime.now(UTC)) is None
    assert _scan(engine, scan.id).status == "failed"


def test_a_partial_run_names_the_files_it_did_not_analyse(client, engine, make_scan, monkeypatch):
    from app.workflows.scans import router as scans_router

    scan_id = make_scan(status="partial")
    sarif = (
        b'{"runs": [{"invocations": [{"toolExecutionNotifications": [{"level": "error", '
        b'"message": {"text": "syntax error"}, "locations": [{"physicalLocation": '
        b'{"artifactLocation": {"uri": "./app/broken.py"}}}]}]}]}]}'
    )
    with Session(engine) as session:
        session.add_all(
            [
                ToolRun(
                    scan_id=scan_id,
                    tool="codeql",
                    language="python",
                    status="partial",
                    result_key="scans/x/python/codeql.sarif",
                ),
                ToolRun(
                    scan_id=scan_id,
                    tool="semgrep",
                    language="python",
                    status="completed",
                    result_key="scans/x/python/semgrep.sarif",
                ),
            ]
        )
        session.commit()
    read: list[str] = []

    def stored(key: str) -> bytes:
        read.append(key)
        return sarif

    monkeypatch.setattr(scans_router, "_stored_object", stored)
    runs = {r["tool"]: r for r in client.get(f"/api/v1/scans/{scan_id}").json()["tool_runs"]}
    assert runs["codeql"]["unanalysed_files"] == ["app/broken.py"]
    assert runs["semgrep"]["unanalysed_files"] is None
    assert read == ["scans/x/python/codeql.sarif"]  # a completed run's log is never read
    # The report names them too, with every run that did not complete and nothing else.
    report = client.get(f"/api/v1/scans/{scan_id}/report").json()
    assert [(r["tool"], r["unanalysed_files"]) for r in report["incomplete_tool_runs"]] == [
        ("codeql", ["app/broken.py"])
    ]

    def unreadable(key: str) -> bytes:
        raise OSError("storage down")

    monkeypatch.setattr(scans_router, "_stored_object", unreadable)
    runs = {r["tool"]: r for r in client.get(f"/api/v1/scans/{scan_id}").json()["tool_runs"]}
    assert runs["codeql"]["unanalysed_files"] is None


def test_a_cancelled_scan_stops_before_its_next_tool(
    client: TestClient, engine, storage, make_scan, monkeypatch: pytest.MonkeyPatch
):
    """Once the lease's renewal finds the scan cancelled, no further tool starts: the worker
    does not run its scanners to the end for nothing, and lets go of the queue message."""
    leases: list[lifecycle.LeaseKeeper] = []

    class QuickLease(lifecycle.LeaseKeeper):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **{**kwargs, "heartbeat_seconds": 0.02})
            leases.append(self)

    monkeypatch.setattr(scan_task, "LeaseKeeper", QuickLease)
    scan_id = make_scan()
    started: list[list[str]] = []

    def tool(command: list[str], **kwargs: Any) -> Any:
        started.append(command)
        raise AssertionError("no tool may start after the cancel")

    def cancelled_then_next_tool(**kwargs: Any) -> PipelineResult:
        response = client.post(f"/api/v1/scans/{scan_id}/cancel")
        assert response.status_code == 200
        assert leases[0].lost.wait(5)  # the next renewal notices the cancel
        kwargs["invoke_fn"](["semgrep", "--version"])
        raise AssertionError("the next tool was not refused")

    status = _execute(
        engine, storage, scan_id, run_pipeline_fn=cancelled_then_next_tool, invoke_fn=tool
    )
    assert status == "discarded" and started == []
    assert _scan(engine, scan_id).status == "cancelled"


def test_fenced_storage_stops_asking_once_the_attempt_lost_its_scan(engine, storage, make_scan):
    scan_id = make_scan()
    claim = _claim(engine, scan_id, at=datetime.now(UTC))
    lost = threading.Event()
    fenced = lifecycle.FencedStorage(storage, lambda: Session(engine), scan_id, claim, lost=lost)
    fenced.put_object(Bucket="b", Key="k", Body=b"1")
    with Session(engine) as session:
        mark_scan_failed(session, scan_id, "stopped", now=datetime.now(UTC))
    with pytest.raises(ScanClaimLost):
        fenced.ensure_held()
    assert lost.is_set()  # found by the check: the attempt's other steps see it at once

    asked: list[str] = []

    def database() -> Session:
        asked.append("db")
        return Session(engine)

    fenced = lifecycle.FencedStorage(storage, database, scan_id, claim, lost=lost)
    with pytest.raises(ScanClaimLost):
        fenced.put_object(Bucket="b", Key="k", Body=b"2")
    assert asked == [] and storage.objects[("b", "k")] == b"1"
