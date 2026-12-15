"""The life of a scan around its analysis: queueing, leases, fenced writes, reconciliation.

States. `queued` and `running` are the only states a scan leaves; the five terminal states are
never merged: `completed`, `partial` (some steps did not complete; the others' results are
stored), `failed` (ended with an error, or never started; no result), `interrupted` (stopped
from outside before it finished: its worker died or restarted, its lease ran out, or the
processing time limit was reached; no result) and `cancelled` (by the user; no result).

Ownership. A worker that claims a scan gets a claim token (`persist.claim_scan`). Every write of
that attempt checks the token in the same statement (`persist.owns`): renewing the lease
(`LeaseKeeper`), uploading artifacts (`FencedStorage`), storing the result and recording a
failure. A cancelled, interrupted or re-claimed scan therefore never receives a late write from
the process that lost it.

Bounds. A running scan holds a lease the attempt renews every `scan_heartbeat_seconds`; once the
lease has run out (`scan_lease_seconds`) `reconcile` interrupts the scan. A worker node that
starts again interrupts at once the scans it held before it started. A queued scan fails when no
worker has been seen for `scan_queue_worker_grace_seconds` while it waited, and in any case after
`scan_queue_timeout_seconds`. The API runs `reconcile` every `scan_reconcile_interval_seconds`
(`Reconciler`), so these bounds hold even when no worker ever comes back.
"""

import logging
import shutil
import tempfile
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from kombu.exceptions import OperationalError as BrokerOperationalError
from redis.exceptions import RedisError
from sqlalchemy import and_, create_engine, or_, select, update
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from app.core import worker_registry
from app.core.config import Settings
from app.features.scans.models import Scan
from app.workflows.scans.exceptions import QueueUnavailable, ScanClaimLost
from app.workflows.scans.persist import end_scan, owns

if TYPE_CHECKING:
    from types_boto3_s3.client import S3Client

logger = logging.getLogger(__name__)

SessionFactory = Callable[[], Session]

WORKER_RESTARTED = (
    "Interrupted: the scan worker ({worker}) restarted while this scan was running; the "
    "analysis did not complete and no result was stored."
)
LEASE_EXPIRED = (
    "Interrupted: the scan worker gave no sign of life for {seconds} s (its lease ran out); "
    "the analysis did not complete and no result was stored."
)
TIME_LIMIT = (
    "Interrupted: the processing time limit of {seconds} s was reached; the analysis did not "
    "complete and no result was stored."
)
NO_WORKER = (
    "Not started: no scan worker was available for {seconds} s while the scan was queued; "
    "nothing was analysed."
)
QUEUE_TIMEOUT = (
    "Not started: the scan waited in the queue for more than {seconds} s; nothing was analysed."
)
NOT_QUEUED = (
    "Not queued: the scan queue (Redis) could not be reached ({error}); nothing was analysed."
)
CANCELLED = "Cancelled by the user before the scan finished; no result was stored."

# What sending a task raises when the broker is unreachable.
BROKER_ERRORS: tuple[type[Exception], ...] = (BrokerOperationalError, RedisError, OSError)


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _send_within(send: Callable[[str], object], scan_id: str, seconds: float) -> None:
    """Run `send`, giving up after `seconds` (0: no limit) with a TimeoutError.

    An unreachable broker can hold a publish for several failed connection attempts (each one a
    name lookup of seconds when the Redis container is stopped); the request must not wait for
    all of them. The abandoned attempt ends on its own; should it still deliver the message, the
    scan it names has been recorded as failed by then and is not claimable (`persist.claim_scan`).
    """
    if seconds <= 0:
        send(scan_id)
        return
    outcome: list[BaseException] = []
    done = threading.Event()

    def attempt() -> None:
        try:
            send(scan_id)
        except BaseException as exc:
            outcome.append(exc)
        finally:
            done.set()

    threading.Thread(target=attempt, name=f"enqueue-{scan_id}", daemon=True).start()
    if not done.wait(seconds):
        raise TimeoutError(f"no answer from the queue within {seconds:g} s")
    if outcome:
        raise outcome[0]


def enqueue(
    session: Session, scan: Scan, send: Callable[[str], object], *, timeout: float = 0
) -> None:
    """Hand a queued scan to the worker queue, or fail it with the reason and raise a 503.

    A scan whose message never reached the broker would otherwise stay queued for ever.
    `timeout` bounds the wait for the broker (`scan_enqueue_timeout_seconds`).
    """
    try:
        _send_within(send, str(scan.id), timeout)
    except BROKER_ERRORS as exc:
        logger.exception("Could not queue scan %s", scan.id)
        reason = NOT_QUEUED.format(error=f"{type(exc).__name__}: {exc}"[:300])
        end_scan(session, scan.id, "failed", reason, now=_utcnow())
        raise QueueUnavailable(
            f"The scan queue (Redis) is unavailable; scan {scan.id} was recorded as failed "
            "and nothing was analysed. Start it again when the queue is back."
        ) from exc


class LeaseKeeper:
    """Renews a running attempt's lease from a daemon thread while the attempt runs.

    `lost` is set once a renewal (or a fenced write) finds the scan no longer held by this
    attempt (cancelled, interrupted, claimed again or deleted). The attempt reads it before each
    tool, language and upload (`task.execute_scan`) and stops there, so it neither keeps its
    scanners running nor keeps the queue message held; its later writes are refused anyway.
    """

    def __init__(
        self,
        session_factory: SessionFactory,
        scan_id: uuid.UUID,
        claim: uuid.UUID,
        *,
        heartbeat_seconds: float,
        lease_seconds: float,
        clock: Callable[[], datetime] = _utcnow,
    ) -> None:
        self.session_factory, self.scan_id, self.claim = session_factory, scan_id, claim
        self.heartbeat_seconds, self.lease_seconds, self.clock = (
            heartbeat_seconds,
            lease_seconds,
            clock,
        )
        self.lost = threading.Event()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name=f"lease-{scan_id}", daemon=True)

    def renew(self, seconds: float | None = None) -> bool:
        """Extend the lease to now + `seconds` (the lease by default); False if not held."""
        until = self.clock() + timedelta(seconds=self.lease_seconds if seconds is None else seconds)
        with self.session_factory() as session:
            changed = session.scalar(
                update(Scan)
                .where(Scan.id == self.scan_id, owns(self.claim))
                .values(lease_expires_at=until)
                .returning(Scan.id)
            )
            session.commit()
        if changed is None and not self.lost.is_set():
            logger.warning("Scan %s is no longer held by this attempt", self.scan_id)
            self.lost.set()
        return changed is not None

    def _run(self) -> None:
        while not self._stop.wait(self.heartbeat_seconds):
            try:
                self.renew()
            except Exception:  # the database may be down for a while; try again next round
                logger.warning("Could not renew the lease of scan %s", self.scan_id, exc_info=True)

    def __enter__(self) -> "LeaseKeeper":
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._stop.set()
        self._thread.join(timeout=10)


class FencedStorage:
    """The object store for one attempt: an upload is refused once the attempt lost the scan.

    Artifact keys are per scan (`scans/<id>/...`), so without this a process that lost its scan
    could overwrite the artifacts of the attempt that holds it, or of a finished result. The
    check and the upload are not atomic: an upload that passed the check just before the scan
    was cancelled may still land, even after the scan was deleted permanently; the deletion
    sweeps the folder a second time for that (`data_lifecycle.service.purge_rows`).
    """

    def __init__(
        self,
        storage: "S3Client",
        session_factory: SessionFactory,
        scan_id: uuid.UUID,
        claim: uuid.UUID,
        *,
        lost: threading.Event | None = None,
    ) -> None:
        self._storage, self._factory, self._scan_id, self._claim = (
            storage,
            session_factory,
            scan_id,
            claim,
        )
        self._lock = threading.Lock()
        # Shared with the attempt's LeaseKeeper: once set, nothing more is uploaded or asked.
        self.lost = lost if lost is not None else threading.Event()

    def holds(self) -> bool:
        if self.lost.is_set():
            return False
        with self._lock, self._factory() as session:
            held = (
                session.scalar(select(Scan.id).where(Scan.id == self._scan_id, owns(self._claim)))
                is not None
            )
        if not held:
            self.lost.set()
        return held

    def ensure_held(self) -> None:
        """Raise `ScanClaimLost` once the attempt no longer holds its scan (asks the database)."""
        if not self.holds():
            raise ScanClaimLost(f"Scan {self._scan_id} is no longer held by this attempt")

    def put_object(self, **kwargs: Any) -> Any:
        self.ensure_held()
        return self._storage.put_object(**kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._storage, name)


@dataclass
class Reconciled:
    interrupted: list[uuid.UUID] = field(default_factory=list)
    failed: list[uuid.UUID] = field(default_factory=list)


def _end(
    session: Session, condition: Any, status: str, reason: str, now: datetime
) -> list[uuid.UUID]:
    """One conditional UPDATE: the condition is checked again by the statement that writes."""
    ids = list(
        session.scalars(
            update(Scan)
            .where(condition)
            .values(status=status, finished_at=now, error_message=reason, lease_expires_at=None)
            .returning(Scan.id)
        )
    )
    session.commit()
    return ids


def reconcile(
    session: Session,
    *,
    now: datetime,
    settings: Settings,
    restarted_worker: str | None = None,
    restarted_at: datetime | None = None,
    worker_last_seen: datetime | None = None,
    registry_available: bool = False,
) -> Reconciled:
    """End every scan that can no longer finish; see the module docstring for the rules.

    `restarted_worker` is a Celery node that has just started (at `restarted_at`): a scan it
    claimed before that runs nowhere. `worker_last_seen` is when any worker was last alive
    (`core.worker_registry.last_seen`); the queued rule that needs it is skipped when the
    registry could not be read.
    """
    done = Reconciled()
    if restarted_worker is not None and restarted_at is not None:
        done.interrupted += _end(
            session,
            and_(
                Scan.status == "running",
                Scan.worker == restarted_worker,
                Scan.started_at < restarted_at,
            ),
            "interrupted",
            WORKER_RESTARTED.format(worker=restarted_worker),
            now,
        )
    lease = settings.scan_lease_seconds
    done.interrupted += _end(
        session,
        and_(
            Scan.status == "running",
            or_(
                Scan.lease_expires_at < now,
                # A scan claimed before leases existed: its start is the last sign of life.
                and_(
                    Scan.lease_expires_at.is_(None),
                    Scan.started_at < now - timedelta(seconds=lease),
                ),
            ),
        ),
        "interrupted",
        LEASE_EXPIRED.format(seconds=lease),
        now,
    )
    grace = settings.scan_queue_worker_grace_seconds
    no_worker_since = now - timedelta(seconds=grace)
    if registry_available and (worker_last_seen is None or worker_last_seen < no_worker_since):
        done.failed += _end(
            session,
            and_(Scan.status == "queued", Scan.created_at < no_worker_since),
            "failed",
            NO_WORKER.format(seconds=grace),
            now,
        )
    timeout = settings.scan_queue_timeout_seconds
    done.failed += _end(
        session,
        and_(Scan.status == "queued", Scan.created_at < now - timedelta(seconds=timeout)),
        "failed",
        QUEUE_TIMEOUT.format(seconds=timeout),
        now,
    )
    for scan_id in done.interrupted:
        logger.warning("Scan %s interrupted: it can no longer finish", scan_id)
    for scan_id in done.failed:
        logger.warning("Scan %s failed: it was never started", scan_id)
    return done


def reconcile_now(
    session_factory: SessionFactory,
    settings: Settings,
    *,
    registry: Callable[[], datetime | None] | None = None,
    restarted_worker: str | None = None,
    restarted_at: datetime | None = None,
    clock: Callable[[], datetime] = _utcnow,
) -> Reconciled:
    """`reconcile` with a fresh session; `registry` reads when a worker was last seen."""
    last_seen, available = None, False
    if registry is not None:
        try:
            last_seen, available = registry(), True
        except Exception:
            logger.warning("Worker registry unavailable; queued scans keep waiting", exc_info=True)
    with session_factory() as session:
        return reconcile(
            session,
            now=clock(),
            settings=settings,
            restarted_worker=restarted_worker,
            restarted_at=restarted_at,
            worker_last_seen=last_seen,
            registry_available=available,
        )


class Reconciler:
    """Runs `reconcile_now` every `interval` seconds from a daemon thread (the API process)."""

    def __init__(self, run: Callable[[], object], interval: float) -> None:
        self.run, self.interval = run, interval
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="scan-reconciler", daemon=True)

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.run()
            except Exception:  # the database may be down; the next round tries again
                logger.warning("Scan reconciliation failed", exc_info=True)

    def start(self) -> "Reconciler":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=10)


def _registry_reader(settings: Settings) -> Callable[[], datetime | None]:
    client = worker_registry.redis_client(settings.redis_url)
    return lambda: worker_registry.last_seen(client)


def start_api_reconciler(settings: Settings) -> Reconciler | None:
    """The API's periodic reconciliation; None when `scan_reconcile_interval_seconds` is 0."""
    if settings.scan_reconcile_interval_seconds <= 0:
        return None
    from app.core.database import SessionLocal

    registry = _registry_reader(settings)
    return Reconciler(
        lambda: reconcile_now(SessionLocal, settings, registry=registry),
        settings.scan_reconcile_interval_seconds,
    ).start()


def remove_stale_workdirs(started_at: datetime, root: Path | None = None) -> list[Path]:
    """Work folders of scans this worker ran before it started (`scan-<id>-*`, D16).

    A folder made after the start belongs to a scan running now and is left alone.
    """
    removed = []
    for path in sorted((root or Path(tempfile.gettempdir())).glob("scan-*")):
        try:
            if path.is_dir() and path.stat().st_mtime < started_at.timestamp():
                shutil.rmtree(path)
                removed.append(path)
        except OSError:
            logger.warning("Could not remove the stale work folder %s", path, exc_info=True)
    return removed


def on_worker_start(
    hostname: str,
    started_at: datetime,
    settings: Settings,
    *,
    session_factory: SessionFactory | None = None,
    workdirs: Path | None = None,
) -> Reconciled:
    """What a worker node does once it is ready: interrupt what it held before, clean up.

    The worker's main process forks its pool processes: it uses its own unpooled engine, so no
    database connection is ever shared with a child. `workdirs` is where scans make their work
    folders (the system temporary directory).
    """
    removed = remove_stale_workdirs(started_at, workdirs)
    if removed:
        logger.info("Removed %d stale scan work folders", len(removed))
    engine = None
    if session_factory is None:
        engine = create_engine(settings.database_url, poolclass=NullPool)
        session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    try:
        return reconcile_now(
            session_factory,
            settings,
            registry=_registry_reader(settings),
            restarted_worker=hostname,
            restarted_at=started_at,
        )
    finally:
        if engine is not None:
            engine.dispose()
