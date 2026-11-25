"""The two scan modes since 2026-11-24: command-injection-v0.7 and v0.8 as members of a composite.

- Standard mode, multi-cwe-v0.19: multi-cwe-v0.18 with command-injection-v0.7 (reason ledger,
  rule G8).
- Deep-review mode, multi-cwe-v0.20: multi-cwe-v0.13 with command-injection-v0.8 (v0.7 plus rule
  G9, confirmed by Joern).

Every other member keeps its manifest. The primary member owns the shared CodeQL database and
Semgrep's file selection; both stay as they were, because the new members detect with v0.3's own
settings. Bandit is the one difference in detection: the new members read its JSON report, so its
step can end partial (it names the files Bandit skipped) where v0.3's ended completed.

The scans below use the synthetic app.py of test_constant_origin_scan. The scanners and Joern are
scripted at their process boundary and the other members' passes report nothing; the composite
run, classification, assessment, adjudication, persistence and the API are the real code. What
must hold: the CWE-78 family decides as the member does when scanned alone, a worker without Joern
gives the standard mode's decisions and a completed scan, and no other family changes.
"""

import hashlib
import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.scanners.profile import CompositeProfile, ScanProfile, load_any_profile
from app.triage import adjudicate as adj
from app.workers.celery_app import celery_app
from app.workflows.scans import task as scan_task
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_constant_origin_scan import (
    ARGV,
    HOSTNAME,
    PARAMETER,
    SCRIPT,
    SOURCE,
    joern,
    pipeline,
)
from tests.workflows.scans.test_families import STEP
from tests.workflows.scans.test_legacy_golden import fixed_archive
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

STANDARD, DEEP = "multi-cwe-v0.19", "multi-cwe-v0.20"
OLD_STANDARD, OLD_DEEP = "multi-cwe-v0.18", "multi-cwe-v0.13"
FAMILY = "command-injection"
OLD_MEMBER = "command-injection-v0.3"
MEMBERS = {STANDARD: "command-injection-v0.7", DEEP: "command-injection-v0.8"}
# What the primary member hands to the scanners: equal settings mean the same shared database and
# the same file selection for Semgrep as under the old member. Bandit's rules and configuration are
# compared apart, below: only the way its report is read differs.
DETECTION_KEYS = (
    "scanners",
    "semgrep_rules",
    "semgrep_target_selection",
    "codeql_queries",
    "codeql_query_sha256",
    "codeql_bundle",
    "jobs",
    "timeout_seconds",
)


def _load(profile_id: str) -> CompositeProfile:
    settings = get_settings()
    profile = load_any_profile(settings.triage_root, settings.scan_profiles[profile_id])
    assert isinstance(profile, CompositeProfile)
    return profile


def _empty_pass(**kwargs: Any) -> tuple[Any, list[Any], bool]:
    """A member's CodeQL pass on the shared database that reports nothing."""
    (kwargs["output"] / f"{kwargs['name']}.sarif").write_text('{"runs": []}\n', encoding="utf-8")
    return {**STEP, "raw_findings": 0}, [], True


def _empty_member_pass(tool: str, **kwargs: Any) -> tuple[Any, list[Any], bool]:
    """A member's own Semgrep or Bandit pass that reports nothing."""
    return _empty_pass(**kwargs)


def _scan(engine: Engine, profile: str, invoke_fn: Any) -> str:
    storage = FakeStorage()
    archive = fixed_archive({"app.py": SOURCE})
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name="CWE-78 members")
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
        scan = Scan(snapshot_id=snapshot.id, config={"profile": profile})
        session.add(scan)
        session.commit()
        scan_id: uuid.UUID = scan.id
    scan_task.execute_scan(
        scan_id,
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=pipeline(),
        invoke_fn=invoke_fn,
        analyze_fn=_empty_pass,
        pass_fn=_empty_member_pass,
    )
    return str(scan_id)


def _decisions(client: TestClient, scan_id: str) -> dict[int, tuple[str, str | None]]:
    """Each located call of app.py: its units' disposition and filter rule, through the API."""
    page = client.get(f"/api/v1/scans/{scan_id}/units", params={"limit": 100}).json()
    out: dict[int, set[tuple[str, str | None]]] = {}
    for unit in page["items"]:
        assert unit["analysis_family"] == FAMILY and unit["path"] == "app.py"
        out.setdefault(unit["start_line"], set()).add((unit["disposition"], unit["filter_rule"]))
    assert all(len(found) == 1 for found in out.values())
    return {line: next(iter(found)) for line, found in out.items()}


def _steps(client: TestClient, scan_id: str) -> dict[str, tuple[str | None, str]]:
    report = client.get(f"/api/v1/scans/{scan_id}/report").json()
    family = next(f for f in report["families"] if f["family"] == FAMILY)
    (language,) = family["languages"]
    return {step["name"]: (step["kind"], step["status"]) for step in language["steps"]}


def _other_families(client: TestClient, scan_id: str) -> list[tuple[Any, ...]]:
    scan = client.get(f"/api/v1/scans/{scan_id}").json()
    return sorted(
        (f["family"], f["profile_id"], f["units"], f["review"], f["filtered"], f["held"])
        for f in scan["families"]
        if f["family"] != FAMILY
    )


@pytest.mark.parametrize(("new", "old"), [(STANDARD, OLD_STANDARD), (DEEP, OLD_DEEP)])
def test_only_the_cwe_78_member_differs_from_the_mode_it_replaces(new: str, old: str):
    ours, baseline = _load(new), _load(old)
    assert ours.composition == baseline.composition
    for (family, member), (old_family, old_member) in zip(
        ours.members, baseline.members, strict=True
    ):
        assert family == old_family
        if old_member.profile_id != OLD_MEMBER:
            assert (member.profile_id, member.manifest_sha256) == (
                old_member.profile_id,
                old_member.manifest_sha256,
            )
            continue
        assert family == FAMILY and member.profile_id == MEMBERS[new]
        assert isinstance(member, ScanProfile) and isinstance(old_member, ScanProfile)
        # JavaScript/TypeScript: the old member's own configuration.
        assert member.configs["javascript"] == old_member.configs["javascript"]
        python, old_python = member.configs["python"], old_member.configs["python"]
        for key in DETECTION_KEYS:
            assert python[key] == old_python[key], key
        assert {k: v for k, v in python["bandit"].items() if k != "report"} == old_python["bandit"]
        assert (member.policy, member.rule_claims) == (old_member.policy, old_member.rule_claims)


def test_the_standard_mode_takes_no_longer_and_the_deep_mode_adds_joern():
    standard, deep = _load(STANDARD), _load(DEEP)
    assert scan_task.worst_case_seconds(standard) == scan_task.worst_case_seconds(
        _load(OLD_STANDARD)
    )
    second = deep.members[0][1].configs["python"]["adjudication"]["constant_origin"][
        "second_source"
    ]
    worst = scan_task.worst_case_seconds(deep)
    assert worst == scan_task.worst_case_seconds(_load(OLD_DEEP)) + 2 * second["timeout_seconds"]
    assert worst < scan_task.SOFT_TIME_LIMIT < scan_task.TIME_LIMIT
    assert scan_task.TIME_LIMIT < celery_app.conf.broker_transport_options["visibility_timeout"]


def test_the_standard_mode_decides_as_command_injection_v0_7(client: TestClient, engine: Engine):
    scan_id = _scan(engine, STANDARD, joern(HOSTNAME, SCRIPT))
    assert client.get(f"/api/v1/scans/{scan_id}").json()["status"] == "completed"
    assert _decisions(client, scan_id) == {
        HOSTNAME: ("review", None),
        SCRIPT: ("review", None),
        PARAMETER: ("review", None),
        ARGV: ("filtered", adj.CONSTANT_ARGV),
    }
    # The standard mode never asks Joern.
    assert "joern-confirm" not in _steps(client, scan_id)


def test_the_deep_mode_decides_as_command_injection_v0_8(client: TestClient, engine: Engine):
    scan_id = _scan(engine, DEEP, joern(HOSTNAME, SCRIPT))
    assert client.get(f"/api/v1/scans/{scan_id}").json()["status"] == "completed"
    assert _decisions(client, scan_id) == {
        HOSTNAME: ("filtered", adj.CONSTANT_ORIGIN),
        SCRIPT: ("filtered", adj.CONSTANT_ORIGIN),
        PARAMETER: ("review", None),
        ARGV: ("filtered", adj.CONSTANT_ARGV),
    }
    # Joern's step is an evidence step of the CWE-78 family, not of any other.
    assert _steps(client, scan_id)["joern-confirm"] == ("evidence", "completed")


def test_the_deep_mode_without_joern_decides_as_the_standard_mode(
    client: TestClient, engine: Engine
):
    without = _scan(engine, DEEP, joern(available=False))
    standard = _scan(engine, STANDARD, joern(available=False))
    assert client.get(f"/api/v1/scans/{without}").json()["status"] == "completed"
    assert _decisions(client, without) == _decisions(client, standard)
    assert _steps(client, without)["joern-confirm"] == ("evidence", "failed")
    page = client.get(f"/api/v1/scans/{without}/units", params={"limit": 100}).json()
    kept = {
        u["start_line"]: u["kept_because"] for u in page["items"] if u["disposition"] == "review"
    }
    assert kept[HOSTNAME] == [adj.EVIDENCE_STEP_FAILED] == kept[SCRIPT]


@pytest.mark.parametrize(("new", "old"), [(STANDARD, OLD_STANDARD), (DEEP, OLD_DEEP)])
def test_no_other_family_changes(client: TestClient, engine: Engine, new: str, old: str):
    ours = _scan(engine, new, joern(HOSTNAME, SCRIPT))
    baseline = _scan(engine, old, joern(HOSTNAME, SCRIPT))
    assert _other_families(client, ours) == _other_families(client, baseline)
    # The old member holds the same four calls; it filters none of them by G8 or G9.
    assert set(_decisions(client, baseline)) == {HOSTNAME, SCRIPT, PARAMETER, ARGV}
