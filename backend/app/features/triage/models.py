"""Persistence models for reconciled location units and policy assessments."""

import uuid
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    ForeignKeyConstraint,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.core.models import JSON_VALUE, Identity


class LocationUnit(Identity, Base):
    """One versioned canonical reconciliation unit within a scan."""

    __tablename__ = "location_units"
    __table_args__ = (
        UniqueConstraint(
            "scan_id",
            "reconciler_version",
            "unit_key",
            name="uq_location_unit_version_key",
        ),
        UniqueConstraint(
            "id",
            "reconciler_version",
            name="uq_location_unit_id_version",
        ),
        CheckConstraint("start_line >= 1", name="ck_location_unit_start_line"),
        CheckConstraint("end_line >= start_line", name="ck_location_unit_end_line"),
        CheckConstraint("start_column >= 1", name="ck_location_unit_start_column"),
        CheckConstraint("end_column >= 1", name="ck_location_unit_end_column"),
        CheckConstraint(
            "end_line > start_line OR end_column >= start_column",
            name="ck_location_unit_end_column_order",
        ),
        CheckConstraint(
            "mapping_status IN "
            "('mapped', 'unmapped', 'role_unresolved', 'column_encoding_requires_review')",
            name="ck_location_unit_mapping_status",
        ),
        CheckConstraint(
            "argument_role IS NULL OR "
            "argument_role IN ('shell_command', 'executable', 'argument_list')",
            name="ck_location_unit_argument_role",
        ),
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), index=True
    )
    unit_key: Mapped[str] = mapped_column(String(160))
    path: Mapped[str | None] = mapped_column(Text)
    start_line: Mapped[int | None]
    end_line: Mapped[int | None]
    start_column: Mapped[int | None]
    end_column: Mapped[int | None]
    sink_kind: Mapped[str | None] = mapped_column(String(160))
    argument_role: Mapped[str | None] = mapped_column(String(32))
    mapping_status: Mapped[str] = mapped_column(String(48))
    reconciler_version: Mapped[str] = mapped_column(String(80))
    locator_version: Mapped[str] = mapped_column(String(80))
    # Units that point at the same call share this key: one review candidate.
    candidate_key: Mapped[str | None] = mapped_column(String(160), index=True)
    # The analysis family that produced the unit, written by composite scans only. A scan
    # with a single profile leaves it empty; its family follows from the profile.
    analysis_family: Mapped[str | None] = mapped_column(String(48), index=True)


class UnitFinding(Identity, Base):
    """One raw finding linked to one versioned reconciliation unit."""

    __tablename__ = "unit_findings"
    __table_args__ = (
        ForeignKeyConstraint(
            ["unit_id", "reconciler_version"],
            ["location_units.id", "location_units.reconciler_version"],
            ondelete="CASCADE",
            name="fk_unit_finding_unit_version",
        ),
        UniqueConstraint("unit_id", "finding_id", name="uq_unit_finding"),
        UniqueConstraint(
            "finding_id",
            "reconciler_version",
            name="uq_finding_reconciler_version",
        ),
    )

    unit_id: Mapped[uuid.UUID] = mapped_column(index=True)
    finding_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), index=True
    )
    reconciler_version: Mapped[str] = mapped_column(String(80))
    match_rule: Mapped[str | None] = mapped_column(String(48))


class UnitAssessment(Identity, Base):
    """One priority-policy assessment for a versioned reconciliation unit."""

    __tablename__ = "unit_assessments"
    __table_args__ = (
        UniqueConstraint("unit_id", "policy_version", name="uq_unit_assessment_policy"),
        CheckConstraint(
            "priority IN ('P1', 'P2', 'U', 'P3', 'P4')",
            name="ck_unit_assessment_priority",
        ),
        CheckConstraint(
            "disposition IN ('review', 'filtered', 'out_of_scope')",
            name="ck_unit_assessment_disposition",
        ),
        CheckConstraint(
            "review_list IS NULL OR review_list IN ('review', 'reference')",
            name="ck_unit_assessment_review_list",
        ),
    )

    unit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("location_units.id", ondelete="CASCADE"), index=True
    )
    # Tools, claims, traces, predicates and unknowns: the evidence record as computed.
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON_VALUE, default=dict)
    priority: Mapped[str] = mapped_column(String(4))
    # 'filtered': a tool proved the candidate false, so it left the main review list.
    # The unit, its alerts and the evidence stay; `evidence` holds the adjudication record.
    # 'out_of_scope': the unit lies in a file its family's declared review scope leaves out
    # (app/triage/review_scope.py); it is stored and traceable, but neither reviewed nor filtered.
    disposition: Mapped[str] = mapped_column(String(16), default="review", server_default="review")
    # The list a review-disposition unit sits on ('review' or 'reference', from
    # `evidence["review_list"]`); NULL for a scan written without lists, whose units stay on the
    # review list.
    review_list: Mapped[str | None] = mapped_column(String(16), default=None)
    decision_id: Mapped[str] = mapped_column(String(48))
    matched_conditions: Mapped[list[str]] = mapped_column(JSON_VALUE, default=list)
    reason: Mapped[str] = mapped_column(Text)
    policy_id: Mapped[str] = mapped_column(String(80))
    policy_version: Mapped[str] = mapped_column(String(80))
    policy_sha256: Mapped[str] = mapped_column(String(64))
    spec_sha256: Mapped[str] = mapped_column(String(64))
    rule_claims_version: Mapped[str] = mapped_column(String(80))
    rule_claims_sha256: Mapped[str] = mapped_column(String(64))
