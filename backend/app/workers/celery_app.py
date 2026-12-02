import logging
import socket
from datetime import UTC, datetime
from typing import Any

from celery import Celery
from celery.signals import after_setup_logger, worker_init, worker_ready, worker_shutdown

from app import models  # noqa: F401  (every table, so tasks' foreign keys resolve)
from app.core import worker_registry
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.workflows.scans.lifecycle import on_worker_start

logger = logging.getLogger(__name__)

celery_app = Celery(
    "security_triage", broker=get_settings().redis_url, include=["app.workflows.scans.task"]
)
# Workflow tasks are shared_task proxies resolved against the current app, which Celery keeps
# per thread. FastAPI runs sync endpoints in a threadpool, where it would otherwise fall back
# to an unconfigured default app (amqp://localhost): make this the default for every thread.
celery_app.set_default()
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    task_ignore_result=True,
    worker_prefetch_multiplier=1,
    broker_connection_retry_on_startup=True,
    timezone="UTC",
    # Redis redelivers unacknowledged tasks after this; acks_late tasks (run_scan) must finish
    # well within it, or a long scan would start again on another worker while still running.
    # run_scan's hard limit is 17220 s (app.workflows.scans.task); a test keeps the two apart.
    # Raised from 4 h with multi-cwe-v0.6, whose worst case passed the old timeout.
    # A connection that cannot be made fails within seconds: sending a scan while Redis is down
    # must answer the request (503) instead of hanging it (app.workflows.scans.lifecycle).
    broker_transport_options={"visibility_timeout": 5 * 60 * 60, "socket_connect_timeout": 3},
    broker_connection_timeout=3,
    task_publish_retry_policy={
        "max_retries": 1,
        "interval_start": 0,
        "interval_step": 0.5,
        "interval_max": 0.5,
    },
)


# after_setup_logger adds our `app` logger config on top of Celery's own.
# (Connecting to setup_logging instead would disable Celery's logging entirely.)
@after_setup_logger.connect
def _configure_logging(**_: object) -> None:
    configure_logging()


@celery_app.task(name="triage.ping")
def ping() -> str:
    """Smoke task only; scan results will be persisted in PostgreSQL."""
    return "pong"


class _WorkerNode:
    """This worker process's start time and its record in the worker registry."""

    started_at: datetime | None = None
    publisher: worker_registry.Publisher | None = None


@worker_init.connect
def _remember_start(**_: object) -> None:
    # Before the pool takes any task: a scan claimed by this node before this time runs nowhere.
    _WorkerNode.started_at = datetime.now(UTC)


@worker_ready.connect
def _on_ready(sender: Any = None, **_: object) -> None:
    settings = get_settings()
    hostname = str(getattr(sender, "hostname", None) or f"celery@{socket.gethostname()}")
    started_at = _WorkerNode.started_at or datetime.now(UTC)
    try:
        on_worker_start(hostname, started_at, settings)
    except Exception:  # never keep the worker from running because the check could not run
        logger.exception("Could not reconcile the scans of %s at start", hostname)
    capabilities = worker_registry.read_capabilities()
    record = {
        "hostname": hostname,
        "started_at": started_at.isoformat(),
        "tools": capabilities.get("tools", {}),
        "profiles": capabilities.get("profiles", []),
        "joern_profiles": capabilities.get("joern_profiles", []),
    }
    _WorkerNode.publisher = worker_registry.Publisher(
        worker_registry.redis_client(settings.redis_url), record
    ).start()


@worker_shutdown.connect
def _on_shutdown(**_: object) -> None:
    if _WorkerNode.publisher is not None:
        _WorkerNode.publisher.stop()
