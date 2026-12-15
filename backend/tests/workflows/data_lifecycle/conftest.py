import pytest

from app.workflows.data_lifecycle import actions
from tests.workflows.data_lifecycle.support import MemoryQueue, MemoryStore


@pytest.fixture
def store(monkeypatch: pytest.MonkeyPatch) -> MemoryStore:
    fake = MemoryStore()
    monkeypatch.setattr(actions, "storage_client", lambda: fake)
    return fake


@pytest.fixture
def broker(monkeypatch: pytest.MonkeyPatch) -> MemoryQueue:
    fake = MemoryQueue()
    monkeypatch.setattr(actions, "broker_client", lambda: fake)
    return fake
