"""Worker registry: a live worker's record expires unless renewed, and is withdrawn on stop."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.core import worker_registry

NOW = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)


class FakeRedis:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}
        self.ttl: dict[str, int | None] = {}
        self.fail = False

    def pipeline(self) -> "FakeRedis":
        return self

    def set(self, key: str, value: str, ex: int | None = None) -> None:
        if self.fail:
            raise ConnectionError("redis down")
        self.values[key], self.ttl[key] = value, ex

    def execute(self) -> None:
        return None

    def get(self, key: str) -> str | None:
        return self.values.get(key)

    def delete(self, key: str) -> None:
        self.values.pop(key, None)

    def scan_iter(self, match: str) -> list[str]:
        return [key for key in self.values if key.startswith(match.rstrip("*"))]


def test_a_published_record_expires_and_names_when_a_worker_was_last_seen():
    redis = FakeRedis()
    worker_registry.publish(redis, {"hostname": "celery@a", "tools": {}}, now=NOW)  # type: ignore[arg-type]
    key = worker_registry.KEY_PREFIX + "celery@a"
    assert redis.ttl[key] == worker_registry.RECORD_TTL_SECONDS
    assert worker_registry.last_seen(redis) == NOW  # type: ignore[arg-type]
    [record] = worker_registry.live_workers(redis)  # type: ignore[arg-type]
    assert record == {"hostname": "celery@a", "tools": {}, "seen_at": NOW.isoformat()}
    worker_registry.withdraw(redis, "celery@a")  # type: ignore[arg-type]
    assert worker_registry.live_workers(redis) == []  # type: ignore[arg-type]
    assert worker_registry.last_seen(redis) == NOW  # type: ignore[arg-type]


def test_unreadable_records_are_skipped_and_no_worker_means_none_seen():
    redis = FakeRedis()
    assert worker_registry.last_seen(redis) is None  # type: ignore[arg-type]
    redis.values[worker_registry.KEY_PREFIX + "broken"] = "{not json"
    assert worker_registry.live_workers(redis) == []  # type: ignore[arg-type]


def test_the_publisher_renews_until_stopped_and_survives_redis_errors():
    redis = FakeRedis()
    publisher = worker_registry.Publisher(
        redis,  # type: ignore[arg-type]
        {"hostname": "celery@a"},
        interval=0.01,
        clock=lambda: NOW,
    )
    redis.fail = True
    assert publisher.publish_once() is False
    redis.fail = False
    publisher.start()
    assert json.loads(redis.values[worker_registry.KEY_PREFIX + "celery@a"])["seen_at"]
    publisher.stop()
    assert worker_registry.KEY_PREFIX + "celery@a" not in redis.values


def test_capabilities_round_trip_and_default_to_unknown(tmp_path: Path):
    path = tmp_path / "tools.json"
    assert worker_registry.read_capabilities(path) == {}
    data: dict[str, Any] = {"tools": {"codeql": "2.23.3", "joern": None}, "profiles": ["p"]}
    worker_registry.write_capabilities(data, path)
    assert worker_registry.read_capabilities(path) == data
    path.write_text("[1, 2]", encoding="utf-8")
    assert worker_registry.read_capabilities(path) == {}
