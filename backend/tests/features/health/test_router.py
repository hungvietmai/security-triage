import json
from unittest.mock import MagicMock

import pytest
from redis import Redis
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core import worker_registry
from app.core.database import Base
from app.features.health import service

WORKER = {
    "hostname": "celery@worker-a",
    "started_at": "2026-12-01T08:00:00+00:00",
    "seen_at": "2026-12-01T08:00:20+00:00",
    "tools": {"semgrep": "1.150.0", "codeql": "2.23.3", "joern": None},
}


class FakeRedis:
    """Enough of a Redis client for the probes and the worker registry."""

    def __init__(self, records: dict[str, str] | None = None) -> None:
        self.records = records or {}

    def __enter__(self) -> "FakeRedis":
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def ping(self) -> bool:
        return True

    def scan_iter(self, match: str) -> list[str]:
        return [key for key in self.records if key.startswith(match.rstrip("*"))]

    def get(self, key: str) -> str | None:
        return self.records.get(key)


@pytest.fixture
def healthy_externals(monkeypatch):
    """Redis and S3 answer and one worker is alive; PostgreSQL is the real test database."""
    alive = FakeRedis({worker_registry.KEY_PREFIX + str(WORKER["hostname"]): json.dumps(WORKER)})
    monkeypatch.setattr(Redis, "from_url", MagicMock(return_value=alive))
    monkeypatch.setattr(service, "get_s3_client", MagicMock())


def test_liveness_does_not_require_dependencies(client):
    assert client.get("/api/v1/health/live").json() == {"status": "ok"}


def test_readiness_success_names_the_live_worker_and_its_tools(client, healthy_externals):
    response = client.get("/api/v1/health/ready")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["checks"] == {"postgres": "ok", "redis": "ok", "storage": "ok", "worker": "ok"}
    [worker] = body["workers"]
    assert worker["hostname"] == "celery@worker-a"
    # A missing tool is reported as missing, never as present.
    assert worker["tools"] == {"semgrep": "1.150.0", "codeql": "2.23.3", "joern": None}


def test_readiness_without_a_worker_is_degraded_but_the_api_still_answers(client, monkeypatch):
    # D7: the worker stopped; the API's own dependencies are fine.
    monkeypatch.setattr(Redis, "from_url", MagicMock(return_value=FakeRedis()))
    monkeypatch.setattr(service, "get_s3_client", MagicMock())
    response = client.get("/api/v1/health/ready")
    assert response.status_code == 200
    assert response.json() == {
        "status": "degraded",
        "checks": {"postgres": "ok", "redis": "ok", "storage": "ok", "worker": "unavailable"},
        "workers": [],
    }


def test_readiness_distinguishes_storage_failure(client, healthy_externals, monkeypatch):
    storage = MagicMock()
    storage.return_value.head_bucket.side_effect = OSError("Unavailable")
    monkeypatch.setattr(service, "get_s3_client", storage)
    response = client.get("/api/v1/health/ready")
    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "degraded"
    assert body["checks"] == {
        "postgres": "ok",
        "redis": "ok",
        "storage": "unavailable",
        "worker": "ok",
    }


def test_readiness_reports_redis_failure(client, healthy_externals, monkeypatch):
    monkeypatch.setattr(Redis, "from_url", MagicMock(side_effect=ConnectionError("refused")))
    response = client.get("/api/v1/health/ready")
    assert response.status_code == 503
    # Without Redis the worker registry cannot be read either: no worker is claimed alive.
    assert response.json()["checks"]["redis"] == "unavailable"
    assert response.json()["checks"]["worker"] == "unavailable"


def test_postgres_check_fails_without_schema_and_leaves_session_usable(engine):
    # A database that is reachable but not migrated must not count as ready.
    Base.metadata.drop_all(engine)
    with Session(engine) as session:
        assert service.check_postgres(session) == "unavailable"
        # The failed statement was rolled back, so the session still works.
        assert session.execute(text("SELECT 1")).scalar_one() == 1
