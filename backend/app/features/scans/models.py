import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.core.models import JSON_VALUE, Identity, Lifecycle

SCAN_STATUSES = ("queued", "running", "completed", "partial", "failed", "interrupted", "cancelled")


class Scan(Identity, Lifecycle, Base):
    """One analysis request over a snapshot, executed by the run_scan worker task.

    Terminal states are kept apart: `completed` (every step completed), `partial` (some steps did
    not complete, the others' results are stored), `failed` (the scan ended with an error and no
    result), `interrupted` (stopped from outside before it finished: its worker died or restarted,
    its lease expired or the processing time limit was reached; no result) and `cancelled` (by
    the user; no result). See app.workflows.scans.lifecycle.
    """

    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'partial', 'failed', 'interrupted', "
            "'cancelled')",
            name="ck_scan_status",
        ),
        UniqueConstraint("retry_of", name="uq_scan_retry_of"),
    )

    snapshot_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("source_snapshots.id", ondelete="CASCADE"), index=True
    )
    status: Mapped[str] = mapped_column(String(24), default="queued")
    config: Mapped[dict[str, Any]] = mapped_column(JSON_VALUE, default=dict)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error_message: Mapped[str | None] = mapped_column(Text)
    # Object-storage artifacts of the run: {name: {"key", "sha256", "size"}}.
    artifacts: Mapped[dict[str, Any]] = mapped_column(JSON_VALUE, default=dict)
    # Versions this scan's units and assessments were written with; reads select by them.
    reconciler_version: Mapped[str | None] = mapped_column(String(80))
    policy_version: Mapped[str | None] = mapped_column(String(80))
    # The execution attempt allowed to write this scan's results: set when a worker claims the
    # scan; every later write of that attempt (lease, artifacts, results, failure) checks it, so
    # a process that lost the scan (cancelled, interrupted, claimed again) cannot write late.
    claim_token: Mapped[uuid.UUID | None]
    # Celery node of the claiming worker: when that node starts again it runs nothing yet, so a
    # scan it still holds as running was interrupted by its restart.
    worker: Mapped[str | None] = mapped_column(String(255))
    # Renewed by the running attempt; a running scan whose lease has expired is interrupted.
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # The failed, interrupted or cancelled scan this one starts again; one retry per scan.
    retry_of: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("scans.id", ondelete="SET NULL"))


class ToolRun(Identity, Base):
    """One Semgrep or CodeQL invocation within a scan; retries get a new attempt."""

    __tablename__ = "tool_runs"
    __table_args__ = (
        UniqueConstraint("scan_id", "tool", "language", "attempt", name="uq_tool_run_attempt"),
        CheckConstraint("attempt > 0", name="ck_tool_run_attempt"),
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled')",
            name="ck_tool_run_status",
        ),
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), index=True
    )
    tool: Mapped[str] = mapped_column(String(32))
    language: Mapped[str] = mapped_column(String(32))
    attempt: Mapped[int] = mapped_column(default=1)
    status: Mapped[str] = mapped_column(String(24), default="queued")
    tool_version: Mapped[str | None] = mapped_column(String(80))
    config: Mapped[dict[str, Any]] = mapped_column(JSON_VALUE, default=dict)
    result_key: Mapped[str | None] = mapped_column(Text)
    log_key: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    exit_code: Mapped[int | None]
    error_message: Mapped[str | None] = mapped_column(Text)
