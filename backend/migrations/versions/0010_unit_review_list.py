"""Store the list a review unit sits on: `unit_assessments.review_list`.

A unit of the CWE-89 member `multi-cwe-v0.31` with disposition `review` is on the `review` list or
the `reference` list (`bandit-base-list-v1`). The column is NULL for every row written before this
revision, and no stored row changes on upgrade: such a unit stays on the review list. A downgrade
drops the column; the list stays in the assessment evidence.
"""

import sqlalchemy as sa
from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Batch mode: SQLite (the test database) cannot ALTER a constraint; PostgreSQL gets ALTERs.
    with op.batch_alter_table("unit_assessments") as batch:
        batch.add_column(sa.Column("review_list", sa.String(length=16), nullable=True))
        batch.create_check_constraint(
            "ck_unit_assessment_review_list",
            "review_list IS NULL OR review_list IN ('review', 'reference')",
        )


def downgrade() -> None:
    with op.batch_alter_table("unit_assessments") as batch:
        batch.drop_constraint("ck_unit_assessment_review_list", type_="check")
        batch.drop_column("review_list")
