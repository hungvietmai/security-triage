"""Read-only endpoints for scans whose profile names a safety policy; they write nothing.

Kept apart from the scan endpoints on purpose: a scan of any other profile answers exactly what
it always answered, byte for byte, and these two endpoints answer 404 for it.
"""

import uuid
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import SessionDep
from app.core.exceptions import ErrorResponse
from app.features.scans.models import Scan
from app.features.triage.models import LocationUnit, UnitAssessment
from app.workflows.scans import service
from app.workflows.scans.dependencies import ScanDep
from app.workflows.scans.exceptions import (
    DossierNotFound,
    ScanWithoutPolicy,
    ScanWithoutResult,
    UnitNotFound,
)
from app.workflows.scans.terms import display_terms

# States in which a scan holds no stored result: queued and running scans have none yet,
# and a failed, interrupted or cancelled one never stores any (lifecycle). A `partial`
# scan has a result, from the steps that completed; it is served, marked not complete.
NO_RESULT_STATES = ("queued", "running", "failed", "interrupted", "cancelled")

router = APIRouter(tags=["scans"])
NOT_FOUND: dict[int | str, dict[str, Any]] = {
    404: {"model": ErrorResponse, "description": "Not found"}
}
# Counts of the policy summary -> the names served. Never added up under one name.
_FILTERED = {
    "on_evidence": "filtered_on_evidence",
    "under_declared_assumptions": "filtered_under_declared_assumptions",
    "under_recorded_rule_conditions": "filtered_under_recorded_rule_conditions",
    "state_not_derived": "filtered_by_member_state_not_derived",
}
_STATES = ("safe_on_evidence", "conditional", "not_enough_evidence")


class ScanPolicy(BaseModel):
    """What the safety policy did in a scan; a state of evidence is not a verdict on the code."""

    scan_id: uuid.UUID
    scan_status: str = Field(
        description="The scan's own state. Only `completed` is complete: a `partial` "
        "scan's counts come from the steps that completed"
    )
    complete: bool = Field(description="Whether every step of the scan completed")
    profile: str | None
    policy: str
    mode: str
    rule_proposals: int = Field(
        description="Units a rule of a member proposed to filter; the policy reviewed each"
    )
    states: dict[str, int] = Field(
        description="Those units by the state the decision rests on: safe_on_evidence, "
        "conditional, not_enough_evidence"
    )
    filtered_counts: dict[str, int] = Field(
        description="Filtered units by what the filter rests on. `on_evidence` alone is "
        "'filtered as safe on evidence'; the other counts are conditional decisions, or "
        "filters without a derived state, and are never added to it"
    )
    kept_by_policy: int = Field(
        description="Units a rule proposed to filter and the policy kept for review"
    )
    languages: dict[str, dict[str, Any]] = Field(
        description="Per language the policy summary (policy-summary-v1), with the counts of "
        "each weakness group"
    )


class UnitDossier(BaseModel):
    """The evidence dossier of one unit (evidence-dossier-v1) and the policy's own record."""

    unit_id: uuid.UUID
    scan_status: str = Field(
        description="The scan's own state; the dossier of a `partial` scan states its coverage"
    )
    disposition: str
    dossier: dict[str, Any] = Field(
        description="Eight parts: sources (tool, rule, origin class), location (file, lines, "
        "sink), code_evidence (every item with file and line), conditions, assumptions, "
        "coverage (every step with its status; for a partial step the state of the unit's "
        "file), priority (list, list rule, reason, tier), decision (final, the policy's "
        "decision, code and state, and the rule's proposal)"
    )
    policy_decision: dict[str, Any] | None = Field(
        description="The safety policy's full record when a rule proposed to filter the unit "
        "or the evidence provider had something to show; else null"
    )


def require_result(scan: Scan) -> None:
    """Refuse a scan that holds no stored result, saying which state it is in."""
    if scan.status in NO_RESULT_STATES:
        raise ScanWithoutResult(
            f"Scan is {scan.status}: no policy result or dossier was stored for it"
        )


def scan_policy(scan: Scan) -> dict[str, Any]:
    require_result(scan)
    languages: dict[str, dict[str, Any]] | None = scan.config.get("safety_policy")
    if not languages:
        raise ScanWithoutPolicy()
    first = next(iter(languages.values()))

    def total(key: str) -> int:
        return sum(int(found.get("counts", {}).get(key, 0)) for found in languages.values())

    return {
        "scan_id": scan.id,
        "scan_status": scan.status,
        "complete": scan.status == "completed",
        "profile": scan.config.get("profile_id") or scan.config.get("profile"),
        "policy": first["policy"],
        "mode": first["mode"],
        "rule_proposals": total("rule_proposals"),
        "states": {state: total(f"state_{state}") for state in _STATES},
        "filtered_counts": {name: total(key) for name, key in _FILTERED.items()},
        "kept_by_policy": total("kept_by_policy"),
        "languages": languages,
    }


def unit_dossier(session: Session, scan: Scan, unit_id: uuid.UUID) -> dict[str, Any]:
    require_result(scan)
    if not scan.config.get("safety_policy"):
        raise ScanWithoutPolicy()
    row = session.execute(
        select(LocationUnit.id, UnitAssessment.disposition, UnitAssessment.evidence)
        .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
        .where(LocationUnit.id == unit_id, *service.result_filters(scan))
    ).one_or_none()
    if row is None:
        raise UnitNotFound()
    evidence: dict[str, Any] = row.evidence or {}
    if not evidence.get("dossier"):
        raise DossierNotFound()
    return {
        "unit_id": row.id,
        "scan_status": scan.status,
        "disposition": row.disposition,
        "dossier": evidence["dossier"],
        "policy_decision": evidence.get("policy_decision"),
    }


@router.get("/scans/{scan_id}/policy", response_model=ScanPolicy, responses=NOT_FOUND)
def get_scan_policy(scan: ScanDep) -> ScanPolicy:
    """What the safety policy did in a scan, the filtered counts kept apart.

    404 for a scan of any profile that names no safety policy.
    """
    return ScanPolicy.model_validate(display_terms(scan_policy(scan)))


@router.get(
    "/scans/{scan_id}/units/{unit_id}/dossier", response_model=UnitDossier, responses=NOT_FOUND
)
def get_unit_dossier(scan: ScanDep, unit_id: uuid.UUID, session: SessionDep) -> UnitDossier:
    """The evidence dossier of a unit: who reported it, where, on what code evidence, under
    which conditions and assumptions, with what coverage, why it has its place, and what was
    decided against what the rule proposed."""
    return UnitDossier.model_validate(display_terms(unit_dossier(session, scan, unit_id)))
