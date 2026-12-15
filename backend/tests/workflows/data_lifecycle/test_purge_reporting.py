"""What a permanent deletion reports about the stored files it leaves to be removed.

The request removes stored objects for a few seconds at most after its commit and leaves the
rest to the API's drainer, so a large deletion answers in time; it reports how many of its
recorded removals are still left. The preview of a deletion also counts the files in the scan
folders that no row names (attempts that failed before recording them), or says they may exist.
"""

import itertools
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from app.features.storage.models import StorageDeletion
from app.workflows.data_lifecycle import actions, outbox
from tests.workflows.data_lifecycle.support import BUCKET, MemoryStore, seed_tree

API = "/api/v1"


def _recorded(engine: Engine) -> int:
    with Session(engine) as session:
        return session.scalar(select(func.count()).select_from(StorageDeletion)) or 0


def _impact(client: TestClient, project_id: object, action: str) -> Any:
    response = client.get(f"{API}/data/projects/{project_id}/impact", params={"action": action})
    assert response.status_code == 200, response.text
    return response.json()


def test_a_deletion_reports_the_removals_it_left_to_the_drainer(
    client: TestClient,
    engine: Engine,
    session: Session,
    store: MemoryStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tree = seed_tree(session, store, snapshots=2, statuses=("completed", "failed"))
    monkeypatch.setattr(actions, "PURGE_DRAIN_SECONDS", 0.0)  # no time to remove anything
    assert client.post(f"{API}/data/projects/{tree.project_id}/trash").status_code == 200

    response = client.post(
        f"{API}/data/projects/{tree.project_id}/purge", json={"confirmation": "Dự án thử"}
    )

    assert response.status_code == 200, response.text
    body = response.json()
    # Four scan folders and two archives are recorded, none removed by the request yet.
    assert (body["pending_storage_deletions"], body["scheduled_storage_deletions"]) == (6, 0)
    assert _recorded(engine) == 6 and store.deleted == []
    outbox.drain(lambda: Session(engine), store)  # type: ignore[arg-type]  # the API's drainer
    assert _recorded(engine) == 0
    assert not [key for key in store.keys() if str(tree.project_id) in key]


def test_a_large_folder_stops_at_the_deadline_and_goes_on_in_the_next_round(
    engine: Engine, store: MemoryStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    for index in range(1500):  # two pages of the store's listing
        store.put_object(Bucket=BUCKET, Key=f"scans/gone/{index:04}.log", Body=b"x")
    with Session(engine) as session:
        session.add(
            StorageDeletion(bucket=BUCKET, key="scans/gone/", kind="prefix", origin="scan gone")
        )
        session.commit()
    checks = itertools.count()
    # Before the row: in time; after the first page of the folder: the deadline has passed.
    monkeypatch.setattr(outbox, "_past", lambda deadline: next(checks) >= 1)

    drained = outbox.drain(lambda: Session(engine), store, deadline=0.0)  # type: ignore[arg-type]

    assert drained.done == [] and drained.failed == [] and len(drained.unfinished) == 1
    assert drained.removed_objects == 1000 and len(store.keys()) == 500
    assert _recorded(engine) == 1  # not a failure: no attempt counted
    with Session(engine) as session:
        assert session.scalars(select(StorageDeletion)).one().attempts == 0
    monkeypatch.setattr(outbox, "_past", lambda deadline: False)
    drained = outbox.drain(lambda: Session(engine), store)  # type: ignore[arg-type]
    assert len(drained.done) == 1 and store.keys() == set() and _recorded(engine) == 0


def test_the_preview_counts_files_no_row_names_or_says_they_may_exist(
    client: TestClient, session: Session, store: MemoryStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    tree = seed_tree(session, store, statuses=("completed", "failed"))
    failed = tree.scan_ids[1]
    store.put_object(Bucket=BUCKET, Key=f"scans/{failed}/python/codeql.sarif", Body=b"x" * 300)
    store.put_object(Bucket=BUCKET, Key=f"scans/{failed}/python/codeql.log", Body=b"y" * 20)
    assert client.post(f"{API}/data/projects/{tree.project_id}/trash").status_code == 200

    totals = _impact(client, tree.project_id, "purge")["totals"]
    # The completed scan's recorded SARIF and log are counted as its files, not here.
    assert (totals["unrecorded_files"], totals["unrecorded_bytes"]) == (2, 320)
    assert totals["artifact_files"] == 2
    # Only a deletion removes them; the other actions do not list the store.
    assert _impact(client, tree.project_id, "restore")["totals"]["unrecorded_files"] is None

    monkeypatch.setattr(actions, "UNRECORDED_SCAN_LIMIT", 1)  # too many scans to list
    assert _impact(client, tree.project_id, "purge")["totals"]["unrecorded_files"] is None
    monkeypatch.setattr(actions, "UNRECORDED_SCAN_LIMIT", 200)
    store.fail_deletes = True  # the store cannot be listed either
    totals = _impact(client, tree.project_id, "purge")["totals"]
    assert totals["unrecorded_files"] is None and totals["unrecorded_bytes"] is None
