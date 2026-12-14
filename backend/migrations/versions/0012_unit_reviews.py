"""The review sheet: `unit_reviews`, a reviewer's verdicts on the location units of a scan.

A new table only; no stored row of another table changes. Rows are only ever added (the newest
row of a scan and unit key is the current verdict). A downgrade drops the table and its verdicts.
"""

import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "unit_reviews",
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("unit_key", sa.String(length=160), nullable=False),
        sa.Column("verdict", sa.String(length=24), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("reviewer", sa.String(length=120), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "verdict IN ('confirmed', 'false_positive', 'uncertain')", name="ck_unit_review_verdict"
        ),
        sa.ForeignKeyConstraint(
            ["scan_id"], ["scans.id"], name="unit_reviews_scan_id_fkey", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="unit_reviews_pkey"),
    )
    op.create_index("ix_unit_reviews_scan_id", "unit_reviews", ["scan_id"])
    op.create_index("ix_unit_reviews_scan_unit_key", "unit_reviews", ["scan_id", "unit_key"])


def downgrade() -> None:
    op.drop_index("ix_unit_reviews_scan_unit_key", table_name="unit_reviews")
    op.drop_index("ix_unit_reviews_scan_id", table_name="unit_reviews")
    op.drop_table("unit_reviews")
