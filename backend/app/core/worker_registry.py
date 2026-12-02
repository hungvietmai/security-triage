"""Which scan workers are alive and what they can run, published through Redis.

The worker's main process writes one record per Celery node, with a time to live, when it is
ready and then every `PUBLISH_SECONDS` (`app.workers.celery_app`), and removes it on a clean
shutdown; a worker that dies stops renewing it, so the record disappears after
`RECORD_TTL_SECONDS`. The API reads the records for readiness (`/health/ready`) and the scan
lifecycle reads `last_seen` to decide whether a queued scan can still be picked up. A record
names the tools `scripts.check_worker` found when the worker started (`CAPABILITIES_FILE`).
"""

import json
import logging
import tempfile
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from redis import Redis

logger = logging.getLogger(__name__)

KEY_PREFIX = "security-triage:worker:"
LAST_SEEN_KEY = "security-triage:workers:last-seen"
# A worker that dies without a clean shutdown is reported unavailable within the time to live
# (audit E, D7: within 30 s); two renewals may be missed before a live worker's record lapses.
RECORD_TTL_SECONDS = 30
PUBLISH_SECONDS = 10
CAPABILITIES_FILE = Path(tempfile.gettempdir()) / "security-triage-worker-tools.json"


def redis_client(url: str) -> "Redis":
    # Short timeouts: readiness and the lifecycle check must answer even when Redis is gone.
    return Redis.from_url(url, socket_connect_timeout=2, socket_timeout=2)


def publish(client: "Redis", record: dict[str, Any], *, now: datetime) -> None:
    """Write (or renew) one worker's record and the time any worker was last seen alive."""
    seen = {**record, "seen_at": now.isoformat()}
    pipe = client.pipeline()
    pipe.set(KEY_PREFIX + record["hostname"], json.dumps(seen), ex=RECORD_TTL_SECONDS)
    pipe.set(LAST_SEEN_KEY, now.isoformat())
    pipe.execute()


def withdraw(client: "Redis", hostname: str) -> None:
    client.delete(KEY_PREFIX + hostname)


def live_workers(client: "Redis") -> list[dict[str, Any]]:
    """Records of the workers alive now, by hostname."""
    records = []
    for key in sorted(client.scan_iter(match=KEY_PREFIX + "*")):
        raw = cast("bytes | str | None", client.get(key))
        if raw is None:  # expired between the scan and the read
            continue
        try:
            records.append(json.loads(raw))
        except ValueError:
            logger.warning("Unreadable worker record %r", key)
    return records


def last_seen(client: "Redis") -> datetime | None:
    raw = cast("bytes | str | None", client.get(LAST_SEEN_KEY))
    if raw is None:
        return None
    value = datetime.fromisoformat(raw.decode() if isinstance(raw, bytes) else str(raw))
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def write_capabilities(data: dict[str, Any], path: Path = CAPABILITIES_FILE) -> None:
    path.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")


def read_capabilities(path: Path = CAPABILITIES_FILE) -> dict[str, Any]:
    """What check_worker found at start; empty when it wrote nothing (then tools are unknown)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


class Publisher:
    """Renews one worker's record from a daemon thread until `stop()`."""

    def __init__(
        self,
        client: "Redis",
        record: dict[str, Any],
        *,
        interval: float = PUBLISH_SECONDS,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.client, self.record, self.interval, self.clock = client, record, interval, clock
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="worker-registry", daemon=True)

    def publish_once(self) -> bool:
        try:
            publish(self.client, self.record, now=self.clock())
        except Exception:  # Redis may be down; the next round tries again
            logger.warning("Could not publish the worker record", exc_info=True)
            return False
        return True

    def start(self) -> "Publisher":
        self.publish_once()
        self._thread.start()
        return self

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            self.publish_once()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=5)
        try:
            withdraw(self.client, self.record["hostname"])
        except Exception:
            logger.warning("Could not withdraw the worker record", exc_info=True)
