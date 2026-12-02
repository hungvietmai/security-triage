"""run_scan end to end with a fake pipeline: persistence, idempotency, atomicity and retries."""

import dataclasses
import hashlib
import subprocess
import sys
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from threading import Barrier, Lock
from typing import Any, BinaryIO

import pytest
from sqlalchemy import Engine, event, func, select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.findings.models import Finding
from app.features.projects.models import Project
from app.features.scans.models import Scan, ToolRun
from app.features.sources.models import SourceSnapshot
from app.features.triage.models import LocationUnit, UnitAssessment, UnitFinding
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import CompositeProfile, load_profile
from app.scanners.sarif import Finding as SarifFinding
from app.workers.celery_app import celery_app
from app.workflows.scans import task as scan_module
from app.workflows.scans.persist import _coordinates, persist_scan_result
from tests.workflows.scans.fakes import (
    PATH_SOURCE,
    PYTHON_SOURCE,
    FakeStorage,
    fake_evidence_pipeline,
    fake_pipeline,
    make_archive,
)


@pytest.fixture
def storage() -> FakeStorage:
    return FakeStorage()


@pytest.fixture
def make_scan(engine: Engine, storage: FakeStorage) -> Callable[..., uuid.UUID]:
    def make(
        files: dict[str, str] | None = None,
        *,
        sha256: str | None = None,
        profile: str | None = None,
    ) -> uuid.UUID:
        archive = make_archive(files or {"app.py": PYTHON_SOURCE})
        storage.objects[("sources", "snapshots/s.tgz")] = archive
        with Session(engine) as session:
            project = Project(name="Scan test")
            session.add(project)
            session.flush()
            snapshot = SourceSnapshot(
                project_id=project.id,
                bucket="sources",
                object_key="snapshots/s.tgz",
                sha256=sha256 or hashlib.sha256(archive).hexdigest(),
                status="ready",
            )
            session.add(snapshot)
            session.flush()
            config = {"requested_by": "test", **({"profile": profile} if profile else {})}
            scan = Scan(snapshot_id=snapshot.id, config=config)
            session.add(scan)
            session.commit()
            return scan.id

    return make


def _execute(engine: Engine, storage: FakeStorage, scan_id: uuid.UUID, **kwargs: Any) -> str:
    return scan_module.execute_scan(
        scan_id,
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=kwargs.pop("run_pipeline_fn", fake_pipeline()),
        **kwargs,
    )


def _count(session: Session, model: type[Any]) -> int:
    return session.scalar(select(func.count()).select_from(model)) or 0


def test_execute_scan_persists_every_result_row_and_artifact(engine, storage, make_scan):
    outputs: list[Path] = []
    scan_id = make_scan()

    assert _execute(engine, storage, scan_id, run_pipeline_fn=fake_pipeline(outputs=outputs)) == (
        "completed"
    )

    with Session(engine) as session:
        scan = session.get_one(Scan, scan_id)
        assert scan.status == "completed"
        assert scan.started_at is not None and scan.finished_at is not None
        assert scan.error_message is None
        assert scan.config["requested_by"] == "test"
        assert scan.config["profile_id"] == "command-injection-v0.1"
        assert scan.config["languages"] == ["python"]
        runs = session.scalars(select(ToolRun).order_by(ToolRun.tool)).all()
        assert [(r.tool, r.language, r.status, r.tool_version) for r in runs] == [
            ("codeql", "python", "completed", "2.27.1"),
            ("semgrep", "python", "completed", "1.178.0"),
        ]
        semgrep = next(r for r in runs if r.tool == "semgrep")
        assert semgrep.result_key == f"scans/{scan_id}/python/semgrep.sarif"
        rule_ids = sorted(session.scalars(select(Finding.rule_id)))
        # The staging-path prefix is gone: findings store the pinned rule's ID.
        assert rule_ids == ["dangerous-system-call", "py/command-line-injection"]
        unit = session.scalars(select(LocationUnit)).one()
        assert (unit.path, unit.argument_role, unit.mapping_status) == (
            "app.py",
            "shell_command",
            "mapped",
        )
        assert _count(session, UnitFinding) == 2
        assessment = session.scalars(select(UnitAssessment)).one()
        profile = load_profile(get_settings().triage_root, get_settings().scan_profile)
        assert assessment.policy_sha256 == profile.policy_sha256
        assert assessment.priority in {"P1", "P2", "P3", "P4", "U"}
        assert assessment.evidence["predicate_values"]["agreement"] is True
        snapshot = session.get_one(SourceSnapshot, scan.snapshot_id)
        assert snapshot.provenance_verified_at is not None and snapshot.file_count == 1

        for name in ("python/run.json", "python/units.json", "python/assessments.json"):
            artifact = scan.artifacts[name]
            stored = storage.objects[(get_settings().s3_bucket, artifact["key"])]
            assert hashlib.sha256(stored).hexdigest() == artifact["sha256"]
    # The private work directory never outlives the scan.
    assert outputs and not outputs[0].parent.exists()


def test_v0_2_profile_stores_the_screening_tool_and_classifies_its_alert(
    engine, storage, make_scan
):
    scan_id = make_scan(profile="command-injection-v0.2")
    assert _execute(engine, storage, scan_id, run_pipeline_fn=fake_pipeline()) == "completed"
    with Session(engine) as session:
        scan = session.get_one(Scan, scan_id)
        assert (scan.config["profile_id"], scan.config["policy_version"]) == (
            "command-injection-v0.2",
            "0.2",
        )
        runs = session.scalars(select(ToolRun).order_by(ToolRun.tool)).all()
        assert [(r.tool, r.status, r.tool_version) for r in runs] == [
            ("bandit", "completed", "1.9.4"),
            ("codeql", "completed", "2.27.1"),
            # The adjudication step: evidence queries on the same CodeQL database.
            ("codeql-evidence", "completed", "2.27.1"),
            ("semgrep", "completed", "1.178.0"),
            # Semgrep's dead-branch evidence rules: the open-source adjudication step.
            ("semgrep-evidence", "completed", "1.178.0"),
        ]
        assert scan.artifacts["python/bandit.ini"]["sha256"]
        # os.system is a shell sink, so the whole-call Bandit alert joins the same unit.
        unit = session.scalars(select(LocationUnit)).one()
        assert _count(session, UnitFinding) == 3
        assessment = session.scalars(select(UnitAssessment)).one()
        assert assessment.unit_id == unit.id
        bandit = next(r for r in assessment.evidence["finding_evidence"] if r["tool"] == "bandit")
        assert (bandit["definition_verified"], bandit["claim_family"], bandit["source_type"]) == (
            True,
            "audit",
            "unknown",
        )
        assert assessment.evidence["tools"] == ["bandit", "codeql", "semgrep"]


@pytest.mark.parametrize(
    ("severity", "disposition", "rule"),
    [("LOW", "filtered", "G2_LITERAL_COMMAND"), ("HIGH", "review", None)],
)
def test_a_literal_command_is_filtered_only_with_bandits_literal_rating(
    engine, storage, make_scan, severity, disposition, rule
):
    # A real sink and a real literal proof; Semgrep's audit rule and Bandit report the call.
    scan_id = make_scan(
        {"app.py": "import os\nos.system('ls -l')\n"}, profile="command-injection-v0.2"
    )
    pipeline = fake_pipeline(
        semgrep_rule="subprocess-shell-true", codeql_alert=False, bandit_severity=severity
    )
    assert _execute(engine, storage, scan_id, run_pipeline_fn=pipeline) == "completed"
    with Session(engine) as session:
        assessment = session.scalars(select(UnitAssessment)).one()
        # The policy still ranks the unit; filtering is a separate, recorded decision.
        assert (assessment.priority, assessment.decision_id) == ("P4", "D10_LITERAL")
        assert assessment.disposition == disposition
        record = assessment.evidence["adjudication"]
        assert record["rule"] == rule
        if rule is None:
            assert record["kept_because"] == ["literal_proof_without_second_source"]
        else:
            assert [item["tool"] for item in record["evidence"]] == ["security-triage", "bandit"]
        # Nothing is deleted either way.
        assert _count(session, Finding) == 2 and _count(session, UnitFinding) == 2
        unit = session.scalars(select(LocationUnit)).one()
        assert unit.candidate_key == assessment.evidence["candidate"]["key"]


def test_a_python_file_that_does_not_parse_leaves_the_scan_partial_and_filters_nothing(
    engine, storage, make_scan
):
    """Regression: one file with a syntax error made the Python sink locator fail the scan."""
    files = {
        # Without the broken file this call is filtered by G2 (see the test above).
        "app.py": "import os\nos.system('ls -l')\n",
        "legacy.py": "print 'python 2'\nf(a=1, 2)\n",
    }
    scan_id = make_scan(files, profile="command-injection-v0.2")
    pipeline = fake_pipeline(
        semgrep_rule="subprocess-shell-true", codeql_alert=False, bandit_severity="LOW"
    )
    assert _execute(engine, storage, scan_id, run_pipeline_fn=pipeline) == "partial"
    with Session(engine) as session:
        scan = session.get_one(Scan, scan_id)
        assert scan.status == "partial"
        locator = scan.config["steps"]["python"]["sink-locator"]
        assert locator["status"] == "partial"
        # The call in the file that does parse is still located, ranked and kept for review.
        assessment = session.scalars(select(UnitAssessment)).one()
        assert (assessment.priority, assessment.disposition) == ("P4", "review")
        assert assessment.evidence["adjudication"]["kept_because"] == ["run_incomplete"]
        assert _count(session, Finding) == 2


def test_persist_replaces_results_and_rolls_back_a_failed_write(engine, storage, make_scan):
    scan_id = make_scan()
    with Session(engine) as session:
        snapshot = session.get_one(SourceSnapshot, session.get_one(Scan, scan_id).snapshot_id)
        result = scan_module.scan_snapshot(
            scan_id,
            snapshot,
            settings=get_settings(),
            storage=storage,
            run_pipeline_fn=fake_pipeline(),
        )
        persist_scan_result(session, scan_id, result, now=scan_module._now())
        persist_scan_result(session, scan_id, result, now=scan_module._now())
        counts = [_count(session, m) for m in (ToolRun, Finding, LocationUnit, UnitFinding)]
        assert counts == [2, 2, 1, 2]
        assert _count(session, UnitAssessment) == 1

        # A row the schema rejects half-way through: nothing of the new write survives,
        # and the previous results stay exactly as they were.
        language = result.languages[0]
        bad_assessment = {**language.assessments[0], "priority": "PX"}
        bad = dataclasses.replace(
            result,
            status="partial",
            languages=[dataclasses.replace(language, assessments=[bad_assessment])],
        )
        with pytest.raises(IntegrityError):
            persist_scan_result(session, scan_id, bad, now=scan_module._now())
        assert [_count(session, m) for m in (ToolRun, Finding, LocationUnit, UnitFinding)] == counts
        assert session.get_one(Scan, scan_id).status == "completed"


def test_many_findings_are_batched_and_keep_every_unit_link(engine, storage, make_scan):
    def pipeline(**kwargs: Any) -> PipelineResult:
        result = fake_pipeline()(**kwargs)
        findings: list[SarifFinding] = [
            {**finding, "raw_id": f"{finding['tool']}:0:{index}"}
            for finding in result.findings
            for index in range(50)
        ]
        return dataclasses.replace(result, findings=findings)

    finding_batches: list[int] = []
    with Session(engine) as session:

        @event.listens_for(session, "before_flush")
        def record_batch(session: Session, context: Any, instances: Any) -> None:
            count = sum(isinstance(row, Finding) for row in session.new)
            if count:
                finding_batches.append(count)

        scan_id = make_scan()
        assert (
            scan_module.execute_scan(
                scan_id,
                session_factory=lambda: session,
                storage=storage,
                run_pipeline_fn=pipeline,
            )
            == "completed"
        )

        assert sum(finding_batches) == 100
        assert len(finding_batches) <= 2
        assert _count(session, Finding) == _count(session, UnitFinding) == 100
        assert _count(session, LocationUnit) == _count(session, UnitAssessment) == 1
        for run in session.scalars(select(ToolRun)):
            indexes = session.scalars(
                select(Finding.result_index)
                .where(Finding.tool_run_id == run.id)
                .order_by(Finding.result_index)
            ).all()
            assert indexes == list(range(50))


def test_failed_persistence_marks_the_scan_failed(engine, storage, make_scan, monkeypatch):
    scan_id = make_scan()

    def broken(session: Session, *args: Any, **kwargs: Any) -> None:
        session.add(ToolRun(scan_id=scan_id, tool="semgrep", language="python"))
        session.flush()
        raise ValueError("write failed half-way")

    monkeypatch.setattr(scan_module, "persist_scan_result", broken)
    assert _execute(engine, storage, scan_id) == "failed"
    with Session(engine) as session:
        scan = session.get_one(Scan, scan_id)
        assert (scan.status, scan.error_message) == ("failed", "ValueError: write failed half-way")
        assert _count(session, ToolRun) == 0


def test_scanner_failure_is_final_without_triage(engine, storage, make_scan):
    scan_id = make_scan()
    assert _execute(engine, storage, scan_id, run_pipeline_fn=fake_pipeline("failed")) == "failed"
    with Session(engine) as session:
        scan = session.get_one(Scan, scan_id)
        assert scan.status == "failed"
        assert scan.error_message is not None and "python/semgrep: failed" in scan.error_message
        assert [r.status for r in session.scalars(select(ToolRun))] == ["failed", "failed"]
        assert _count(session, LocationUnit) == 0


def test_partial_evidence_run_ranks_nothing_and_holds_every_alert(engine, storage, make_scan):
    # Without the evidence query's complete results, a kept alert would look hidden, so the
    # profile ranks nothing. Its alerts are held for review: one unit per reported location.
    scan_id = make_scan({"app.py": PATH_SOURCE}, profile="path-traversal-v0.2")
    pipeline = fake_evidence_pipeline("partial")
    assert _execute(engine, storage, scan_id, run_pipeline_fn=pipeline) == "partial"
    with Session(engine) as session:
        assert session.get_one(Scan, scan_id).config["profile_id"] == "path-traversal-v0.2"
        assert _count(session, Finding) == 3
        assert _count(session, UnitFinding) == 3
        assert _count(session, LocationUnit) == 2
        assessments = session.scalars(select(UnitAssessment)).all()
        assert {(a.priority, a.disposition, a.decision_id) for a in assessments} == {
            ("U", "review", "F10_FAMILY_NOT_RANKED")
        }
        # A single-profile scan stores no family on its units; reads derive it from the profile.
        assert {unit.analysis_family for unit in session.scalars(select(LocationUnit))} == {None}


def test_unknown_profile_fails_the_scan(engine, storage, make_scan):
    scan_id = make_scan(profile="retired-profile")
    assert _execute(engine, storage, scan_id) == "failed"
    with Session(engine) as session:
        message = session.get_one(Scan, scan_id).error_message
        assert message is not None and "Unknown scan profile: retired-profile" in message


def test_languages_combine_into_partial_and_javascript_uses_the_locator(engine, storage, make_scan):
    def pipeline(**kwargs: Any) -> PipelineResult:
        status = "failed" if kwargs["language"] == "python" else "completed"
        return fake_pipeline(status)(**kwargs)

    def invoke(argv: Any, cwd: Path, output: Path, name: str, timeout: float, env: Any = None):
        (output / "sink-locator-v0.json").write_text('{"results": []}', encoding="utf-8")
        return {"status": "completed", "exit_code": 0}

    scan_id = make_scan({"app.py": PYTHON_SOURCE, "index.js": "exec(cmd)\n"})
    assert _execute(engine, storage, scan_id, run_pipeline_fn=pipeline, invoke_fn=invoke) == (
        "partial"
    )
    with Session(engine) as session:
        scan = session.get_one(Scan, scan_id)
        assert scan.config["languages"] == ["javascript", "python"]
        assert "javascript/run.json" in scan.artifacts and "python/run.json" in scan.artifacts
        assert scan.error_message is not None and "python/codeql" in scan.error_message


@pytest.mark.parametrize(
    ("files", "sha256", "reason"),
    [
        (None, "0" * 64, "does not match its recorded SHA-256"),
        ({"README.md": "docs\n"}, None, "no source files in a profile language"),
    ],
)
def test_unusable_snapshots_fail_and_clean_up(engine, storage, make_scan, files, sha256, reason):
    scan_id = make_scan(files, sha256=sha256)
    assert _execute(engine, storage, scan_id) == "failed"
    with Session(engine) as session:
        message = session.get_one(Scan, scan_id).error_message
        assert message is not None and reason in message


def test_unexpected_errors_fail_the_scan_and_remove_the_work_directory(engine, storage, make_scan):
    outputs: list[Path] = []

    def crashing(**kwargs: Any) -> PipelineResult:
        outputs.append(kwargs["output"])
        raise RuntimeError("scanner crashed")

    scan_id = make_scan()
    assert _execute(engine, storage, scan_id, run_pipeline_fn=crashing) == "failed"
    assert not outputs[0].parent.exists()
    with Session(engine) as session:
        assert session.get_one(Scan, scan_id).error_message == "RuntimeError: scanner crashed"


def test_finished_scans_are_not_claimed_again(engine, storage, make_scan):
    scan_id = make_scan()
    assert _execute(engine, storage, scan_id) == "completed"
    assert _execute(engine, storage, scan_id) == "skipped"


def test_storage_initialization_errors_mark_the_scan_failed(engine, make_scan, monkeypatch):
    def broken_storage() -> Any:
        raise ValueError("invalid storage configuration")

    monkeypatch.setattr(scan_module, "get_s3_client", broken_storage)
    scan_id = make_scan()
    assert (
        scan_module.execute_scan(
            scan_id, session_factory=lambda: Session(engine), run_pipeline_fn=fake_pipeline()
        )
        == "failed"
    )
    with Session(engine) as session:
        scan = session.get_one(Scan, scan_id)
        assert scan.status == "failed"
        assert scan.error_message == "ValueError: invalid storage configuration"
        assert _count(session, ToolRun) == 0


def test_failed_status_write_is_logged_when_infrastructure_is_unavailable(monkeypatch, caplog):
    def unavailable() -> Session:
        raise OperationalError("connect", {}, Exception("database unavailable"))

    monkeypatch.setattr(scan_module, "SessionLocal", unavailable)
    scan_id = uuid.uuid4()
    scan_module._fail_quietly(scan_id, "retry limit reached")
    assert len(caplog.records) == 1
    record = caplog.records[0]
    assert record.name == "app.workflows.scans.task"
    assert str(scan_id) in record.getMessage()
    assert record.exc_info is not None


@pytest.fixture
def eager(engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    calls: list[str] = []
    monkeypatch.setattr(scan_module, "SessionLocal", lambda: Session(engine))
    celery_app.conf.task_always_eager = True
    try:
        yield calls
    finally:
        celery_app.conf.task_always_eager = False


def test_run_scan_does_not_retry_a_scanner_failure(engine, storage, make_scan, eager, monkeypatch):
    real = scan_module.execute_scan

    def counted(scan_id: uuid.UUID, **kwargs: Any) -> str:
        eager.append("call")
        return real(
            scan_id,
            session_factory=lambda: Session(engine),
            storage=storage,
            run_pipeline_fn=fake_pipeline("failed"),
            **kwargs,
        )

    monkeypatch.setattr(scan_module, "execute_scan", counted)
    scan_id = make_scan()
    assert scan_module.run_scan.apply(args=(str(scan_id),)).get() == "failed"
    assert eager == ["call"]


def test_run_scan_retries_infrastructure_errors_then_fails(
    engine, storage, make_scan, eager, monkeypatch
):
    real = scan_module.execute_scan
    countdowns: list[int | None] = []

    def down(**_: Any) -> PipelineResult:
        raise OperationalError("SELECT 1", {}, Exception("database unavailable"))

    def counted(scan_id: uuid.UUID, **kwargs: Any) -> str:
        eager.append("call")
        countdowns.append(kwargs["retry_countdown"])
        return real(
            scan_id,
            session_factory=lambda: Session(engine),
            storage=storage,
            run_pipeline_fn=down,
            **kwargs,
        )

    monkeypatch.setattr(scan_module, "execute_scan", counted)
    scan_id = make_scan()
    result = scan_module.run_scan.apply(args=(str(scan_id),))
    assert isinstance(result.result, OperationalError)
    assert len(eager) == scan_module.MAX_RETRIES + 1
    # Each try names the wait before the next one; the last has none and fails the scan itself.
    assert countdowns == [30, 60, 120, None]
    with Session(engine) as session:
        scan = session.get_one(Scan, scan_id)
        assert scan.status == "failed"
        assert scan.error_message is not None and "after retries" in scan.error_message


@pytest.mark.parametrize("profile_id", sorted(get_settings().scan_profiles))
def test_task_time_limits_cover_every_scanner_timeout_in_the_profile(profile_id):
    profile = scan_module.load_scan_profile(get_settings(), profile_id)
    # Every version check and every step, evidence steps included, running to its limit.
    budget = scan_module.worst_case_seconds(profile)
    assert budget < scan_module.SOFT_TIME_LIMIT < scan_module.TIME_LIMIT
    # After the soft limit, an in-flight scanner may still run to its own timeout.
    members = (
        [member for _, member in profile.members]
        if isinstance(profile, CompositeProfile)
        else [profile]
    )
    longest_step = max(
        config["timeout_seconds"] for member in members for config in member.configs.values()
    )
    assert longest_step <= scan_module.LONGEST_SCANNER_STEP
    assert scan_module.TIME_LIMIT - scan_module.SOFT_TIME_LIMIT > longest_step
    visibility = celery_app.conf.broker_transport_options["visibility_timeout"]
    assert scan_module.TIME_LIMIT < visibility
    assert scan_module.run_scan.acks_late


@pytest.mark.parametrize(
    ("region", "expected"),
    [
        ({"startLine": 3}, (3, None, None, None)),
        ({"startLine": 3, "endLine": 2, "startColumn": 4, "endColumn": 1}, (3, None, 4, None)),
        ({"startLine": 0, "endLine": 2}, (None, None, None, None)),
        ({"startLine": 1, "endLine": 2, "startColumn": 9, "endColumn": 1}, (1, 2, 9, 1)),
    ],
)
def test_finding_coordinates_satisfy_the_schema_checks(region, expected):
    coordinates = _coordinates(region)
    assert tuple(coordinates.values()) == expected


def test_a_fresh_worker_process_registers_every_table():
    # conftest imports the model registry, which hides a worker that forgets to: run apart.
    code = (
        "import app.workers.celery_app\n"
        "from app.core.database import Base\n"
        "print(sorted(Base.metadata.tables))\n"
    )
    backend = Path(__file__).resolve().parents[3]
    output = subprocess.run(
        [sys.executable, "-c", code],
        cwd=backend,
        capture_output=True,
        text=True,
        check=True,
        encoding="utf-8",
    ).stdout
    for table in ("projects", "source_snapshots", "findings", "unit_assessments"):
        assert f"'{table}'" in output


@pytest.mark.parametrize("fails", [False, True])
def test_artifact_upload_streams_and_closes_files(tmp_path, fails):
    data = b"scanner log\n"
    (tmp_path / "scanner.log").write_bytes(data)
    (tmp_path / "codeql-db").mkdir()
    bodies: list[BinaryIO] = []
    uploaded: list[bytes] = []

    class Storage:
        def put_object(self, *, Bucket: str, Key: str, Body: BinaryIO) -> None:
            assert not isinstance(Body, bytes)
            assert not Body.closed
            bodies.append(Body)
            if fails:
                raise ConnectionError("storage unavailable")
            uploaded.append(Body.read())

    scan_id = uuid.uuid4()
    if fails:
        with pytest.raises(ConnectionError):
            scan_module._upload(Storage(), "sources", scan_id, "python", tmp_path)  # type: ignore[arg-type]
    else:
        artifacts = scan_module._upload(
            Storage(),  # type: ignore[arg-type]
            "sources",
            scan_id,
            "python",
            tmp_path,
        )
        assert uploaded == [data]
        assert artifacts == {
            "python/scanner.log": {
                "key": f"scans/{scan_id}/python/scanner.log",
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
            }
        }
    assert len(bodies) == 1 and bodies[0].closed


@pytest.mark.parametrize("workers", [1, 2, 4])
def test_uploads_overlap_within_the_worker_limit_and_keep_artifact_order(tmp_path, workers):
    for index in range(8):
        (tmp_path / f"{index}.log").write_bytes(str(index).encode())
    batch = Barrier(workers, timeout=5)
    lock = Lock()
    active = 0
    peak = 0
    bodies: list[BinaryIO] = []
    uploaded: dict[str, bytes] = {}

    class Storage:
        def put_object(self, *, Bucket: str, Key: str, Body: BinaryIO) -> None:
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
                bodies.append(Body)
            try:
                batch.wait()
                uploaded[Key] = Body.read()
            finally:
                with lock:
                    active -= 1

    scan_id = uuid.uuid4()
    artifacts = scan_module._upload(
        Storage(),  # type: ignore[arg-type]
        "sources",
        scan_id,
        "python",
        tmp_path,
        workers=workers,
    )
    assert peak == workers
    assert list(artifacts) == [f"python/{index}.log" for index in range(8)]
    assert len(uploaded) == 8
    assert all(body.closed for body in bodies)
    for index in range(8):
        key = artifacts[f"python/{index}.log"]["key"]
        assert uploaded[key] == str(index).encode()


def test_parallel_upload_failure_waits_for_active_streams_to_close(tmp_path):
    for name in ("a.log", "b.log"):
        (tmp_path / name).write_bytes(b"log")
    started = Barrier(2, timeout=5)
    bodies: list[BinaryIO] = []

    class Storage:
        def put_object(self, *, Bucket: str, Key: str, Body: BinaryIO) -> None:
            bodies.append(Body)
            started.wait()
            if Key.endswith("a.log"):
                raise ConnectionError("storage unavailable")
            assert Body.read() == b"log"

    with pytest.raises(ConnectionError):
        scan_module._upload(
            Storage(),  # type: ignore[arg-type]
            "sources",
            uuid.uuid4(),
            "python",
            tmp_path,
            workers=2,
        )
    assert len(bodies) == 2 and all(body.closed for body in bodies)
