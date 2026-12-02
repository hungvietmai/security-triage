"""Scan lifecycle: the `interrupted` state, the claim and lease of a running attempt, retries.

`scans.status` may also be `interrupted`: a scan stopped from outside before it finished (its
worker died or restarted, its lease expired, the processing time limit was reached), kept apart
from `failed` and `cancelled`. `claim_token`, `worker` and `lease_expires_at` belong to the attempt
that runs the scan; `retry_of` names the scan a retry starts again (one retry per scan). Every new
column is NULL for stored rows and no stored row changes on upgrade. A downgrade turns
`interrupted` scans into `failed` ones (their error message already says what happened) before it
restores the old constraint, and drops the columns.
"""

import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None

STATUSES = "'queued', 'running', 'completed', 'partial', 'failed', 'cancelled'"


def upgrade() -> None:
    # Batch mode: SQLite (the test database) cannot ALTER a constraint; PostgreSQL gets ALTERs.
    with op.batch_alter_table("scans") as batch:
        batch.drop_constraint("ck_scan_status", type_="check")
        batch.create_check_constraint("ck_scan_status", f"status IN ({STATUSES}, 'interrupted')")
        batch.add_column(sa.Column("claim_token", sa.Uuid(), nullable=True))
        batch.add_column(sa.Column("worker", sa.String(length=255), nullable=True))
        batch.add_column(sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("retry_of", sa.Uuid(), nullable=True))
        batch.create_foreign_key(
            "scans_retry_of_fkey", "scans", ["retry_of"], ["id"], ondelete="SET NULL"
        )
        batch.create_unique_constraint("uq_scan_retry_of", ["retry_of"])


def downgrade() -> None:
    op.execute("UPDATE scans SET status = 'failed' WHERE status = 'interrupted'")
    with op.batch_alter_table("scans") as batch:
        batch.drop_constraint("uq_scan_retry_of", type_="unique")
        batch.drop_constraint("scans_retry_of_fkey", type_="foreignkey")
        batch.drop_column("retry_of")
        batch.drop_column("lease_expires_at")
        batch.drop_column("worker")
        batch.drop_column("claim_token")
        batch.drop_constraint("ck_scan_status", type_="check")
        batch.create_check_constraint("ck_scan_status", f"status IN ({STATUSES})")
