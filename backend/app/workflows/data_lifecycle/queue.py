"""Scan ids in the Celery broker (Redis): the only place Redis names a scan.

Celery stores no results here (`task_ignore_result`), leases live in PostgreSQL
(`scans.lease_expires_at`) and the worker registry names workers, not scans. A `scans.run_scan`
message names its scan in its first argument. It waits in the list `celery` until a worker takes
it; a worker that took it keeps it in the hash `unacked` (field: delivery tag, value:
`[message, exchange, routing key]`) until the task ends, because the task acknowledges late.

Cancelling a queued scan leaves its message in the list (the worker skips it when it comes), so a
permanent deletion takes the messages of the deleted scans off the list. Messages a worker holds
are left alone: that worker skips a scan that no longer exists.
"""

import base64
import json
import logging
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

if TYPE_CHECKING:
    from redis import Redis

logger = logging.getLogger(__name__)

QUEUE = "celery"
UNACKED = "unacked"
SCAN_TASK = "scans.run_scan"


@dataclass(frozen=True)
class QueuedScan:
    raw: bytes
    scan_id: str
    task_id: str | None


def _scan_of(message: dict[str, Any]) -> tuple[str, str | None] | None:
    headers = message.get("headers") or {}
    if headers.get("task") != SCAN_TASK:
        return None
    body = message.get("body")
    if not isinstance(body, str):
        return None
    if (message.get("properties") or {}).get("body_encoding") == "base64":
        body = base64.b64decode(body).decode("utf-8")
    args = json.loads(body)[0]
    if not args:
        return None
    return str(args[0]), headers.get("id")


def parse(raw: bytes | str) -> QueuedScan | None:
    """The scan a raw queue message names; None for another task or an unreadable message."""
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    try:
        found = _scan_of(json.loads(data))
    except (ValueError, TypeError, KeyError, IndexError):
        logger.warning("Unreadable queue message: %.120r", data)
        return None
    if found is None:
        return None
    return QueuedScan(raw=data, scan_id=found[0], task_id=found[1])


def queued(client: "Redis") -> list[QueuedScan]:
    raws = cast("list[bytes]", client.lrange(QUEUE, 0, -1))
    return [item for item in (parse(raw) for raw in raws) if item is not None]


def held(client: "Redis") -> list[QueuedScan]:
    """Messages a worker has taken and not yet acknowledged."""
    found: list[QueuedScan] = []
    for raw in cast("dict[bytes, bytes]", client.hgetall(UNACKED)).values():
        try:
            message = json.loads(raw)[0]
        except (ValueError, TypeError, IndexError):
            continue
        item = parse(json.dumps(message))
        if item is not None:
            found.append(item)
    return found


def remove_scan_messages(client: "Redis", scan_ids: Iterable[str]) -> int:
    """Take the waiting messages of these scans off the queue; the number removed."""
    wanted = {str(scan_id) for scan_id in scan_ids}
    removed = 0
    for item in queued(client):
        if item.scan_id in wanted:
            removed += int(cast("int", client.lrem(QUEUE, 1, cast("str", item.raw))))
    return removed
