"""The safety policy and the dossiers under the product's scan lifecycle (candidate int2).

Three checks that the frozen policy step and the product's lease/cancel/retry lifecycle, merged
without a textual conflict, also work together:

- S1: a scan whose lease is lost while the policy step runs (cancelled, or claimed again by
  another attempt) stores NO policy result and NO dossier; the stale attempt writes nothing.
- S3: `GET /scans/{id}/policy` and `.../dossier` on a scan that holds no result (queued,
  cancelled, interrupted, retried) answer with the scan's state, and on a partial scan they say
  it is not complete.
- S2: the soft time limit stays above the worst case of every registered profile, the safety
  policy adds no scanner time, and the product's override cannot lift it past the broker's limit.

The tools are scripted at their boundary; the scan task, the lease, the policy step, persistence
and the HTTP API are the product's own code.
"""

import dataclasses
import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from celery.exceptions import SoftTimeLimitExceeded
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.projects.models import Project
from app.features.scans.models import Scan, ToolRun
from app.features.sources.models import SourceSnapshot
from app.features.triage.models import LocationUnit, UnitAssessment
from app.scanners.pipeline import PipelineResult
from app.workers.celery_app import celery_app
from app.workflows.scans import lifecycle
from app.workflows.scans import task as scan_task
from app.workflows.scans.persist import claim_scan
from app.workflows.scans.policy_step import PolicyStep
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_cwe78_members_composite import _empty_member_pass, _empty_pass
from tests.workflows.scans.test_legacy_golden import fixed_archive
from tests.workflows.scans.test_policy_scan_task import (
    FIXTURE,
    MINIMAL,
    no_tool,
    profile,
    tools,
)
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401


@pytest.fixture
def storage() -> FakeStorage:
    return FakeStorage()


@pytest.fixture
def queued(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    sent: list[str] = []
    monkeypatch.setattr(scan_task.run_scan, "delay", sent.append)
    return sent


def make_scan(engine: Engine, storage: FakeStorage) -> uuid.UUID:
    archive = fixed_archive({"app.py": FIXTURE})
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name="Policy lifecycle")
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
        record = Scan(snapshot_id=snapshot.id, config={"profile": MINIMAL})
        session.add(record)
        session.commit()
        return record.id


def execute(engine: Engine, storage: FakeStorage, scan_id: uuid.UUID, **kwargs: Any) -> str:
    return scan_task.execute_scan(
        scan_id,
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=kwargs.pop("run_pipeline_fn", tools(FIXTURE)),
        invoke_fn=no_tool,
        analyze_fn=_empty_pass,
        pass_fn=_empty_member_pass,
        **kwargs,
    )


def scan_row(engine: Engine, scan_id: uuid.UUID) -> Scan:
    with Session(engine, expire_on_commit=False) as session:
        return session.get_one(Scan, scan_id)


def stored_rows(engine: Engine, scan_id: uuid.UUID) -> tuple[int, int, int]:
    """Tool runs, units and unit assessments (the dossiers live there) stored for a scan."""
    with Session(engine) as session:
        runs = session.scalar(select(func.count()).where(ToolRun.scan_id == scan_id)) or 0
        units = session.scalar(select(func.count()).where(LocationUnit.scan_id == scan_id)) or 0
        assessments = (
            session.scalar(
                select(func.count())
                .select_from(UnitAssessment)
                .join(LocationUnit, UnitAssessment.unit_id == LocationUnit.id)
                .where(LocationUnit.scan_id == scan_id)
            )
            or 0
        )
    return runs, units, assessments


def assert_nothing_stored(engine: Engine, storage: FakeStorage, scan_id: uuid.UUID) -> None:
    assert stored_rows(engine, scan_id) == (0, 0, 0)
    config = scan_row(engine, scan_id).config
    assert "safety_policy" not in config
    assert "dossier" not in json.dumps(config) and "policy_decision" not in json.dumps(config)
    assert not [key for _, key in storage.objects if key.startswith(f"scans/{scan_id}/")]


# --------------------------------------------------------------------------- S1: fencing


def test_a_scan_cancelled_while_the_policy_step_runs_stores_no_policy_result_and_no_dossier(
    client: TestClient, engine: Engine, storage: FakeStorage, monkeypatch: pytest.MonkeyPatch
):
    scan_id = make_scan(engine, storage)
    real = PolicyStep.with_dossiers
    reached: list[str] = []

    def cancelled_at_the_dossiers(self: PolicyStep, composite: Any) -> Any:
        # The step has reviewed every proposal; the dossiers are about to be written.
        reached.append("with_dossiers")
        response = client.post(f"/api/v1/scans/{scan_id}/cancel")
        assert response.status_code == 200 and response.json()["status"] == "cancelled"
        return real(self, composite)

    monkeypatch.setattr(PolicyStep, "with_dossiers", cancelled_at_the_dossiers)
    assert execute(engine, storage, scan_id) == "discarded"
    assert reached == ["with_dossiers"], "the policy step did not run, the test shows nothing"
    scan = scan_row(engine, scan_id)
    assert scan.status == "cancelled" and scan.error_message == lifecycle.CANCELLED
    assert_nothing_stored(engine, storage, scan_id)
    # The API says so, and does not invent a result.
    answer = client.get(f"/api/v1/scans/{scan_id}/policy")
    assert answer.status_code == 404 and "cancelled" in answer.json()["detail"]
    assert client.get(f"/api/v1/scans/{scan_id}/units").json()["items"] == []


def test_a_stale_attempt_stores_no_policy_result_and_the_new_attempt_stores_its_own(
    client: TestClient, engine: Engine, storage: FakeStorage, monkeypatch: pytest.MonkeyPatch
):
    scan_id = make_scan(engine, storage)
    real = PolicyStep.with_dossiers
    stale: list[bool] = [True]

    def claimed_again(self: PolicyStep, composite: Any) -> Any:
        if stale:
            # The message is delivered again and another attempt claims the running scan.
            with Session(engine) as session:
                claim_scan(session, scan_id, now=datetime.now(UTC), worker="celery@worker-b")
        return real(self, composite)

    monkeypatch.setattr(PolicyStep, "with_dossiers", claimed_again)
    assert execute(engine, storage, scan_id) == "discarded"
    assert scan_row(engine, scan_id).status == "running"  # held by the new attempt
    assert_nothing_stored(engine, storage, scan_id)
    # While the new attempt runs there is no result to serve either.
    assert client.get(f"/api/v1/scans/{scan_id}/policy").status_code == 404

    stale.clear()  # the new attempt runs to its end, with no interference
    assert execute(engine, storage, scan_id) == "completed"
    served = client.get(f"/api/v1/scans/{scan_id}/policy")
    assert served.status_code == 200
    body = served.json()
    assert (body["scan_status"], body["complete"]) == ("completed", True)
    _, units, assessments = stored_rows(engine, scan_id)
    assert units == assessments and units >= 5
    for unit in client.get(f"/api/v1/scans/{scan_id}/units", params={"limit": 100}).json()["items"]:
        shown = client.get(f"/api/v1/scans/{scan_id}/units/{unit['id']}/dossier")
        assert shown.status_code == 200 and shown.json()["scan_status"] == "completed"


# --------------------------------------------------------------------------- S3: the endpoints


def assert_no_result_answers(client: TestClient, scan_id: str, state: str) -> None:
    policy = client.get(f"/api/v1/scans/{scan_id}/policy")
    assert policy.status_code == 404
    assert f"Scan is {state}" in policy.json()["detail"]
    dossier = client.get(f"/api/v1/scans/{scan_id}/units/{uuid.uuid4()}/dossier")
    assert dossier.status_code == 404
    assert f"Scan is {state}" in dossier.json()["detail"]
    assert client.get(f"/api/v1/scans/{scan_id}/units").json()["items"] == []


def test_the_policy_endpoints_name_the_state_of_a_queued_cancelled_or_retried_scan(
    client: TestClient, engine: Engine, storage: FakeStorage, queued: list[str]
):
    scan_id = make_scan(engine, storage)
    assert_no_result_answers(client, str(scan_id), "queued")
    assert client.post(f"/api/v1/scans/{scan_id}/cancel").status_code == 200
    assert_no_result_answers(client, str(scan_id), "cancelled")

    retry = client.post(f"/api/v1/scans/{scan_id}/retry")
    assert retry.status_code == 202
    retry_id = uuid.UUID(retry.json()["scan_id"])
    # The new scan has its own state and no result yet; the old one still says cancelled.
    assert_no_result_answers(client, str(retry_id), "queued")
    assert_no_result_answers(client, str(scan_id), "cancelled")
    assert queued[-1] == str(retry_id)

    # The retry runs to its end: it, and only it, has a policy result and dossiers.
    assert execute(engine, storage, retry_id) == "completed"
    assert client.get(f"/api/v1/scans/{retry_id}/policy").json()["complete"] is True
    assert_no_result_answers(client, str(scan_id), "cancelled")
    assert client.get(f"/api/v1/scans/{retry_id}").json()["retry_of"] == str(scan_id)


def test_the_policy_endpoints_name_the_state_of_an_interrupted_scan(
    client: TestClient, engine: Engine, storage: FakeStorage
):
    scan_id = make_scan(engine, storage)

    def too_long(**_: Any) -> PipelineResult:
        raise SoftTimeLimitExceeded()

    assert execute(engine, storage, scan_id, run_pipeline_fn=too_long) == "interrupted"
    assert scan_row(engine, scan_id).status == "interrupted"
    assert_no_result_answers(client, str(scan_id), "interrupted")


def test_a_failed_scan_has_no_policy_result_either(
    client: TestClient, engine: Engine, storage: FakeStorage, monkeypatch: pytest.MonkeyPatch
):
    scan_id = make_scan(engine, storage)

    def broken(*args: Any, **kwargs: Any) -> Any:
        # A member's own crash only makes the scan partial; a failure of the scan itself fails it.
        raise RuntimeError("scan crashed")

    monkeypatch.setattr(scan_task, "scan_snapshot", broken)
    assert execute(engine, storage, scan_id) == "failed"
    assert_no_result_answers(client, str(scan_id), "failed")


def test_a_partial_scan_is_served_and_is_never_marked_complete(
    client: TestClient, engine: Engine, storage: FakeStorage
):
    scan_id = make_scan(engine, storage)
    assert execute(engine, storage, scan_id) == "completed"
    done = client.get(f"/api/v1/scans/{scan_id}/policy").json()
    assert (done["scan_status"], done["complete"]) == ("completed", True)
    # A scan that ended partial keeps the result of the steps that completed (persist); what
    # the endpoint states about it is that it is partial.
    with Session(engine) as session:
        session.get_one(Scan, scan_id).status = "partial"
        session.commit()
    part = client.get(f"/api/v1/scans/{scan_id}/policy")
    assert part.status_code == 200
    assert (part.json()["scan_status"], part.json()["complete"]) == ("partial", False)
    unit = client.get(f"/api/v1/scans/{scan_id}/units", params={"limit": 1}).json()["items"][0]
    shown = client.get(f"/api/v1/scans/{scan_id}/units/{unit['id']}/dossier").json()
    assert shown["scan_status"] == "partial"


# --------------------------------------------------------------------------- S2: time limits


def test_the_soft_time_limit_covers_every_registered_profile_and_the_policy_adds_no_scanner_time():
    settings = get_settings()
    assert MINIMAL in settings.scan_profiles
    budgets = {
        name: scan_task.worst_case_seconds(scan_task.load_scan_profile(settings, name))
        for name in settings.scan_profiles
    }
    soft = scan_task.SOFT_TIME_LIMIT
    # The product's override (SCAN_TIME_LIMIT_SECONDS) is for an operator's test of the limit; the
    # default must stand above the largest budget, for every profile including the candidate.
    assert settings.scan_time_limit_seconds is None
    assert soft == 16200
    assert max(budgets.values()) < soft
    assert budgets[MINIMAL] < soft
    # The step reviews units and writes dossiers in process: no scanner, no added seconds.
    plain = dataclasses.replace(profile(), safety_policy=None)
    assert scan_task.worst_case_seconds(plain) == budgets[MINIMAL]
    # After the soft limit a scanner already running may still run to its own limit, and the
    # hard limit stays below the broker's visibility timeout.
    assert scan_task.TIME_LIMIT == soft + scan_task.LONGEST_SCANNER_STEP + 300
    assert scan_task.TIME_LIMIT < celery_app.conf.broker_transport_options["visibility_timeout"]


# --------------------------------------------------------------------------- M1, M2 (acceptance F)


def failing_evidence(**kwargs: Any) -> PipelineResult:
    """The scripted tools; Semgrep's evidence step failed (timed out), the run `completed`."""
    result: PipelineResult = tools(FIXTURE)(**kwargs)
    steps: Any = {name: dict(step) for name, step in result.steps.items()}
    assert "semgrep-evidence" in steps, "the member runs its evidence step; the test shows nothing"
    steps["semgrep-evidence"] = {
        "status": "failed",
        "exit_code": 124,
        "error": "timed out after 600 s",
        "argv": ["semgrep"],
    }
    return dataclasses.replace(result, steps=steps, evidence_findings=[])


def test_an_evidence_step_that_fails_leaves_the_scan_partial_and_the_api_says_so(
    client: TestClient, engine: Engine, storage: FakeStorage
):
    """M1: the scan was `completed` although a step its filters rest on had failed."""
    scan_id = make_scan(engine, storage)
    assert execute(engine, storage, scan_id, run_pipeline_fn=failing_evidence) == "partial"
    scan = scan_row(engine, scan_id)
    assert scan.status == "partial"
    assert scan.error_message is not None and "semgrep-evidence" in scan.error_message
    body = client.get(f"/api/v1/scans/{scan_id}").json()
    assert body["status"] == "partial" and "semgrep-evidence" in body["error_message"]
    policy = client.get(f"/api/v1/scans/{scan_id}/policy").json()
    assert (policy["scan_status"], policy["complete"]) == ("partial", False)
    # Nothing is filtered on the failed evidence: every unit the rule proposed stays kept.
    assert policy["filtered_counts"]["on_evidence"] == 0


def test_a_worker_that_died_mid_scan_leaves_an_interrupted_scan_not_a_running_one(
    client: TestClient, engine: Engine, storage: FakeStorage
):
    """M2: SIGKILL of the worker. The product's lease and reaper end the scan; nothing is stored."""
    scan_id = make_scan(engine, storage)
    started = datetime.now(UTC)
    with Session(engine) as session:
        claim = claim_scan(
            session, scan_id, now=started, worker="celery@worker-a", lease_seconds=180
        )
    assert claim is not None and scan_row(engine, scan_id).status == "running"
    # The worker is gone: no heartbeat renews the lease. Just after it runs out, the reaper acts.
    with Session(engine) as session:
        reconciled = lifecycle.reconcile(
            session, now=started + timedelta(seconds=181), settings=get_settings()
        )
    assert reconciled.interrupted == [scan_id]
    scan = scan_row(engine, scan_id)
    assert scan.status == "interrupted" and scan.finished_at is not None
    assert scan.error_message == lifecycle.LEASE_EXPIRED.format(
        seconds=get_settings().scan_lease_seconds
    )
    assert_nothing_stored(engine, storage, scan_id)
    assert_no_result_answers(client, str(scan_id), "interrupted")
