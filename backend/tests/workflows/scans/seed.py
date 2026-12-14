"""Stored scans for the list, overview and review-sheet tests, written straight to the database.

Each unit is (key, disposition, review_list, priority); a single-profile scan writes its units with
its own reconciler and policy versions, as the worker does, and may also hold a unit of an OTHER
version (`stale=True`) that no read of the scan may count.
"""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.features.findings.models import Finding
from app.features.projects.models import Project
from app.features.scans.models import Scan, ToolRun
from app.features.sources.models import SourceSnapshot
from app.features.triage.models import LocationUnit, UnitAssessment, UnitFinding
from app.workflows.scans.families import COMPOSITION_VERSION

UnitRow = tuple[str, str, str | None, str]
BASE = datetime(2026, 12, 1, tzinfo=UTC)


@dataclass
class Seeded:
    project_id: uuid.UUID
    snapshot_id: uuid.UUID
    scan_id: uuid.UUID
    unit_ids: dict[str, uuid.UUID]


def project(session: Session, name: str = "Dự án") -> Project:
    record = Project(name=name)
    session.add(record)
    session.flush()
    return record


def snapshot(
    session: Session,
    owner: Project,
    coordinate: str | None = "npm:demo@1.0.0",
    *,
    kind: str = "npm_tarball",
    upload_name: str | None = None,
) -> SourceSnapshot:
    record = SourceSnapshot(
        project_id=owner.id,
        bucket="b",
        object_key=f"snapshots/{uuid.uuid4()}.tgz",
        status="ready",
        sha256="f" * 64,
        source_kind=kind,
        source_coordinate=coordinate,
        upload_name=upload_name,
    )
    session.add(record)
    session.flush()
    return record


def scan(
    session: Session,
    source: SourceSnapshot,
    *,
    profile: str = "command-injection-v0.5",
    status: str = "completed",
    units: list[UnitRow] | None = None,
    composite: bool = False,
    minutes: int = 0,
    family: str = "command-injection",
    stale: bool = False,
    tool: str = "semgrep",
    profile_id: str | None = None,
    held: list[UnitRow] | None = None,
) -> Seeded:
    """A scan as the worker stores it.

    A composite scan carries the composition's version and its units their family's own versions
    (`fam-*`); a single-profile scan carries its profile's versions, and its `held` units carry the
    composition's (`families.hold_unranked`).
    """
    config: dict[str, Any] = {"profile": profile}
    if profile_id is not None:
        config["profile_id"] = profile_id
    if composite:
        config["composition"] = {"id": "test-composition"}
    record = Scan(
        snapshot_id=source.id,
        status=status,
        config=config,
        reconciler_version=COMPOSITION_VERSION if composite else "rec-v1",
        policy_version=COMPOSITION_VERSION if composite else "pol-v1",
        created_at=BASE + timedelta(minutes=minutes),
    )
    session.add(record)
    session.flush()
    run = ToolRun(scan_id=record.id, tool=tool, language="javascript", status="completed")
    session.add(run)
    session.flush()
    ids: dict[str, uuid.UUID] = {}
    rows = list(units or [])
    for index, (key, disposition, review_list, priority) in enumerate(rows):
        ids[key] = _unit(
            session,
            record,
            run,
            index,
            key,
            disposition,
            review_list,
            priority,
            family=family if composite else None,
            versions=("fam-rec-v1", "fam-pol-v1") if composite else ("rec-v1", "pol-v1"),
        )
    for offset, (key, disposition, review_list, priority) in enumerate(held or []):
        ids[key] = _unit(
            session,
            record,
            run,
            len(rows) + 1 + offset,
            key,
            disposition,
            review_list,
            priority,
            family=None,
            versions=(COMPOSITION_VERSION, COMPOSITION_VERSION),
        )
    if stale:
        _unit(
            session,
            record,
            run,
            len(rows),
            "stale",
            "review",
            None,
            "P1",
            family=None,
            versions=("rec-v0", "pol-v0"),
        )
    session.commit()
    return Seeded(source.project_id, source.id, record.id, ids)


def _unit(
    session: Session,
    record: Scan,
    run: ToolRun,
    index: int,
    key: str,
    disposition: str,
    review_list: str | None,
    priority: str,
    *,
    family: str | None,
    versions: tuple[str, str],
) -> uuid.UUID:
    reconciler, policy = versions
    unit = LocationUnit(
        scan_id=record.id,
        unit_key=key,
        path=f"src/{key}.js",
        start_line=index + 1,
        end_line=index + 1,
        start_column=1,
        end_column=10,
        mapping_status="mapped",
        reconciler_version=reconciler,
        locator_version="l1",
        analysis_family=family,
    )
    session.add(unit)
    session.flush()
    finding = Finding(
        tool_run_id=run.id,
        result_index=index,
        rule_id="rule",
        message="Đã gạn trong chú thích của mã: giữ nguyên",
        file_path=unit.path,
        start_line=index + 1,
        start_column=1,
        end_line=index + 1,
        end_column=10,
        evidence={"raw_id": f"{run.tool}:0:{index}"},
    )
    session.add(finding)
    session.flush()
    session.add(UnitFinding(unit_id=unit.id, finding_id=finding.id, reconciler_version=reconciler))
    evidence: dict[str, Any] = {"tools": [run.tool]}
    if review_list is not None:
        evidence["review_list"] = {
            "version": "evidence-list-v1",
            "list": review_list,
            "reason": "Mục vẫn được rà; đây không phải mục đã gạn theo bằng chứng."
            if review_list == "reference"
            else None,
        }
    session.add(
        UnitAssessment(
            unit_id=unit.id,
            priority=priority,
            disposition=disposition,
            review_list=review_list,
            decision_id="D00",
            reason="Đã gạn khỏi danh sách rà chính: lệnh là hằng."
            if disposition == "filtered"
            else "Giữ để rà.",
            policy_id="p",
            policy_version=policy,
            policy_sha256="0" * 64,
            spec_sha256="0" * 64,
            rule_claims_version="c",
            rule_claims_sha256="0" * 64,
            evidence=evidence,
        )
    )
    session.flush()
    return unit.id
