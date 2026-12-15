"""Delayed removals in the storage deletion outbox: `storage_deletions.not_before`.

A permanent deletion of a scan that a worker held recently records a second removal of the
scan's folder (`scans/<id>/`) that waits until `not_before`: an upload the worker had started
before the scan was cancelled may land after the first removal, and the second one takes it away
(app.workflows.data_lifecycle.service.purge_rows). Existing rows keep NULL: removed at once, as
before. A downgrade drops the column; a delayed removal still recorded then becomes due at once,
which can only remove an upload that is still landing earlier than planned.
"""

import sqlalchemy as sa
from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("storage_deletions") as batch:
        batch.add_column(sa.Column("not_before", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("storage_deletions") as batch:
        batch.drop_column("not_before")
