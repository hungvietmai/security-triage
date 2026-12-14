"""Uploaded sources: `source_snapshots.upload_name` and the provenance kind `user_upload`.

A snapshot a user uploads (ZIP file or folder) is stored like a named one, as a gzip tar under one
top-level folder. Its bytes are only identified by their SHA-256 (`provenance_kind = 'user_upload'`)
and it keeps the uploaded file or folder name for display. The new column is NULL for every stored
row and no stored row changes on upgrade. A downgrade removes uploaded snapshots' kind (it sets it
to NULL, which the old constraint allows) before it restores the old constraint, and drops the
column.
"""

import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None

KINDS = "'publisher_verified', 'pinned_manifest', 'tofu'"


def upgrade() -> None:
    # Batch mode: SQLite (the test database) cannot ALTER a constraint; PostgreSQL gets ALTERs.
    with op.batch_alter_table("source_snapshots") as batch:
        batch.add_column(sa.Column("upload_name", sa.Text(), nullable=True))
        batch.drop_constraint("ck_snapshot_provenance_kind", type_="check")
        batch.create_check_constraint(
            "ck_snapshot_provenance_kind",
            f"provenance_kind IS NULL OR provenance_kind IN ({KINDS}, 'user_upload')",
        )


def downgrade() -> None:
    op.execute(
        "UPDATE source_snapshots SET provenance_kind = NULL WHERE provenance_kind = 'user_upload'"
    )
    with op.batch_alter_table("source_snapshots") as batch:
        batch.drop_constraint("ck_snapshot_provenance_kind", type_="check")
        batch.create_check_constraint(
            "ck_snapshot_provenance_kind",
            f"provenance_kind IS NULL OR provenance_kind IN ({KINDS})",
        )
        batch.drop_column("upload_name")
