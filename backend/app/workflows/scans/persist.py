"""Persist one scan's results in a single transaction: replace, never duplicate, never half-write.

Lives in the workflows layer because it writes across features (sources, scans, findings,
triage), which features themselves may not import.
"""

import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, and_, delete, select, update
from sqlalchemy.orm import Session

from app.features.findings.models import Finding
from app.features.scans.models import Scan, ToolRun
from app.features.sources.models import SourceSnapshot
from app.features.triage.models import LocationUnit, UnitAssessment, UnitFinding
from app.workflows.scans.exceptions import ScanClaimLost
from app.workflows.scans.results import LanguageResult, ScanResult

# Steps stored as tool runs. "semgrep-evidence" and "codeql-evidence" are adjudication steps:
# each has a SARIF artifact and timing but no findings of its own.
SCANNERS = ("semgrep", "semgrep-evidence", "bandit", "eslint", "codeql", "codeql-evidence")
# The process layer reports timeouts; the tool-run status vocabulary records them as failures.
_TOOL_STATUS = {"completed": "completed", "partial": "partial"}


def claim_scan(
    session: Session,
    scan_id: uuid.UUID,
    *,
    now: datetime,
    worker: str | None = None,
    lease_seconds: int = 180,
) -> uuid.UUID | None:
    """Mark a queued scan running and return this attempt's claim token; None if not claimable.

    A redelivered or retried task may resume a running one: the new claim replaces the old one,
    so the attempt that held it can no longer write anything (`owns`).
    """
    token = uuid.uuid4()
    claimed_id = session.scalar(
        update(Scan)
        .where(Scan.id == scan_id, Scan.status.in_(("queued", "running")))
        .values(
            status="running",
            started_at=now,
            finished_at=None,
            error_message=None,
            claim_token=token,
            worker=worker,
            lease_expires_at=now + timedelta(seconds=lease_seconds),
        )
        .returning(Scan.id)
    )
    session.commit()
    return token if claimed_id is not None else None


def owns(claim: uuid.UUID) -> ColumnElement[bool]:
    """The scan is still running under this attempt's claim."""
    return and_(Scan.status == "running", Scan.claim_token == claim)


def end_scan(
    session: Session,
    scan_id: uuid.UUID,
    status: str,
    reason: str,
    *,
    now: datetime,
    claim: uuid.UUID | None = None,
) -> bool:
    """Put a scan that has not finished into a terminal state without a result.

    With `claim`, only while this attempt still holds the scan; without, only while the scan is
    still queued or running. A finished scan is never rewritten. True when the row changed.
    """
    session.rollback()
    guard = owns(claim) if claim is not None else Scan.status.in_(("queued", "running"))
    changed = session.scalar(
        update(Scan)
        .where(Scan.id == scan_id, guard)
        .values(status=status, finished_at=now, error_message=reason[:4000], lease_expires_at=None)
        .returning(Scan.id)
    )
    session.commit()
    return changed is not None


def mark_scan_failed(
    session: Session,
    scan_id: uuid.UUID,
    reason: str,
    *,
    now: datetime,
    claim: uuid.UUID | None = None,
) -> bool:
    return end_scan(session, scan_id, "failed", reason, now=now, claim=claim)


def _coordinates(region: dict[str, Any]) -> dict[str, int | None]:
    """SARIF region -> finding columns; anything the schema's ordering checks reject is None."""

    def positive(key: str) -> int | None:
        value = region.get(key)
        return value if type(value) is int and value >= 1 else None

    start_line, end_line = positive("startLine"), positive("endLine")
    start_column, end_column = positive("startColumn"), positive("endColumn")
    if start_line is None:
        return dict.fromkeys(("start_line", "end_line", "start_column", "end_column"))
    if end_line is not None and end_line < start_line:
        end_line = None
    if (
        end_line in (None, start_line)
        and start_column is not None
        and end_column is not None
        and end_column < start_column
    ):
        end_column = None
    return {
        "start_line": start_line,
        "end_line": end_line,
        "start_column": start_column,
        "end_column": end_column,
    }


def _write_findings(
    session: Session,
    scan_id: uuid.UUID,
    result: LanguageResult,
    artifacts: dict[str, dict[str, Any]],
) -> dict[str, uuid.UUID]:
    def key(name: str) -> str | None:
        artifact = artifacts.get(f"{result.language}/{name}")
        return artifact["key"] if artifact else None

    # Claims name each finding's pinned rule; Semgrep's raw ID carries a staging-path prefix.
    canonical = {
        record["raw_id"]: record["canonical_rule_id"]
        for assessment in result.assessments
        for record in assessment["finding_evidence"]
        if record.get("canonical_rule_id")
    }
    runs: list[ToolRun] = []
    for tool in (*SCANNERS, *result.passes):
        step = result.pipeline.steps.get(tool)
        if step is None:
            continue
        run = ToolRun(
            scan_id=scan_id,
            tool=tool,
            language=result.language,
            attempt=1,
            status=_TOOL_STATUS.get(step["status"], "failed"),
            tool_version=result.tool_versions.get(tool),
            config={k: v for k, v in step.items() if k not in {"status", "exit_code", "error"}},
            result_key=key(f"{tool}.sarif"),
            log_key=key(f"{tool}.stderr.log"),
            exit_code=step.get("exit_code"),
            error_message=step.get("error")
            or (step["status"] if step["status"] == "timeout" else None),
        )
        runs.append(run)
    session.add_all(runs)
    session.flush()

    # A composite scan maps each finding with the version of the family part that holds it.
    versions = {
        raw_id: part.unit_version
        for part in result.parts
        for unit in part.units
        for raw_id in unit["raw_finding_ids"]
    }
    findings: list[Finding] = []
    for run in runs:
        tool_findings = [
            f
            for f in result.pipeline.findings
            # A pass on the shared database reports as its tool but is its own run.
            if result.finding_pass.get(f["raw_id"], f["tool"]) == run.tool
        ]
        for index, finding in enumerate(tool_findings):
            evidence: dict[str, Any] = {
                "raw_id": finding["raw_id"],
                "raw_rule_id": finding["rule_id"],
                "raw_result": finding["raw_result"],
            }
            classification = result.classification.get(finding["raw_id"])
            if classification is not None:
                # Kept next to the tool's own labels (cwe_ids), never in their place.
                evidence["classification"] = classification
            row = Finding(
                tool_run_id=run.id,
                result_index=index,
                rule_id=canonical.get(finding["raw_id"]) or finding["rule_id"] or "",
                file_path=finding["reported_path"],
                **_coordinates(finding["reported_region"]),
                message=finding["message"],
                cwe_ids=finding["reported_cwes"],
                classification_source=(
                    (classification["family_basis"] or "unresolved") if classification else None
                ),
                mapping_version=versions.get(finding["raw_id"], result.unit_version),
                evidence=evidence,
            )
            findings.append(row)
    # Resolve IDs in one batch before writing unit links, regardless of finding count.
    session.add_all(findings)
    session.flush()
    return {row.evidence["raw_id"]: row.id for row in findings}


def _write_units(
    session: Session,
    scan_id: uuid.UUID,
    result: LanguageResult,
    finding_ids: dict[str, uuid.UUID],
) -> None:
    units: dict[str, LocationUnit] = {}
    candidates = {
        assessment["unit_id"]: assessment["candidate"]["key"]
        for assessment in result.assessments
        if "candidate" in assessment
    }
    for unit in result.units:
        span = unit["sink_span"]
        units[unit["unit_id"]] = LocationUnit(
            scan_id=scan_id,
            unit_key=unit["unit_id"],
            path=unit["path"],
            start_line=span["startLine"] if span else None,
            end_line=span["endLine"] if span else None,
            start_column=span["startColumn"] if span else None,
            end_column=span["endColumn"] if span else None,
            sink_kind=unit["sink_kind"],
            argument_role=unit["argument_role"],
            mapping_status=unit["mapping_status"],
            reconciler_version=result.unit_version,
            locator_version=result.locator_version,
            candidate_key=candidates.get(unit["unit_id"]),
            analysis_family=result.family,
        )
    session.add_all(units.values())
    session.flush()
    for unit in result.units:
        for mapping in unit["mappings"]:
            session.add(
                UnitFinding(
                    unit_id=units[unit["unit_id"]].id,
                    finding_id=finding_ids[mapping["raw_id"]],
                    reconciler_version=result.unit_version,
                    match_rule=mapping["mapping_method"],
                )
            )
    for assessment in result.assessments:
        session.add(
            UnitAssessment(
                unit_id=units[assessment["unit_id"]].id,
                evidence=assessment,
                priority=assessment["priority"],
                disposition=assessment.get("disposition", "review"),
                review_list=(assessment.get("review_list") or {}).get("list"),
                decision_id=assessment["decision_id"],
                matched_conditions=assessment["matched_conditions"],
                reason=assessment["reason"],
                policy_id=assessment["policy_id"],
                policy_version=assessment["policy_version"],
                policy_sha256=assessment["policy_sha256"],
                spec_sha256=assessment["spec_sha256"],
                rule_claims_version=assessment["rule_claims_version"],
                rule_claims_sha256=assessment["rule_claims_sha256"],
            )
        )


def persist_scan_result(
    session: Session,
    scan_id: uuid.UUID,
    result: ScanResult,
    *,
    now: datetime,
    claim: uuid.UUID | None = None,
) -> None:
    """Replace everything this scan produced before with `result`, atomically.

    With `claim`, the row is locked first and nothing is written unless this attempt still holds
    the scan: a cancelled, interrupted or re-claimed scan raises `ScanClaimLost` untouched.
    """
    try:
        if claim is not None:
            held = session.scalar(
                select(Scan.id).where(Scan.id == scan_id, owns(claim)).with_for_update()
            )
            if held is None:
                raise ScanClaimLost(f"Scan {scan_id} is no longer held by this attempt")
        scan = session.get_one(Scan, scan_id)
        # Database cascades remove findings, unit links and assessments with these rows.
        session.execute(delete(ToolRun).where(ToolRun.scan_id == scan_id))
        session.execute(delete(LocationUnit).where(LocationUnit.scan_id == scan_id))
        for language in result.languages:
            finding_ids = _write_findings(session, scan_id, language, result.artifacts)
            # A composite scan writes one part per family; any other scan is its own part.
            for part in language.parts or (language,):
                _write_units(session, scan_id, part, finding_ids)
        snapshot = session.get_one(SourceSnapshot, scan.snapshot_id)
        snapshot.provenance_verified_at = now
        if snapshot.file_count is None:
            snapshot.file_count = result.source_file_count
        scan.status = result.status
        scan.finished_at = now
        scan.error_message = result.error
        scan.artifacts = result.artifacts
        scan.config = {**scan.config, **result.provenance}
        scan.reconciler_version = result.provenance["reconciler_version"]
        scan.policy_version = result.provenance["policy_version"]
        scan.lease_expires_at = None
        session.commit()
    except BaseException:
        session.rollback()
        raise
