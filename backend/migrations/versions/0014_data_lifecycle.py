"""Data management: archive, trash, protection and the object-store deletion outbox.

Adds `archived_at` and `trashed_at` to projects, source snapshots and scans (NULL: active), the
project protection (`protection` NULL, 'research' or 'user', with `protection_reason`) and the
table `storage_deletions` (objects to remove after a permanent deletion).

Every project stored when this migration runs is research data of the thesis and gets
protection 'research', except the projects the automated end-to-end suites created: their names
contain "E2E" (frontend/tests/e2e/*.spec.ts name them "E2E tải lên …", "Đa CWE … E2E …",
"CWE-22 v0.18 JS E2E …"). The name is matched in Python, case-sensitively, so SQLite and
PostgreSQL decide alike. No other stored row changes.

A downgrade drops the outbox (pending removals are lost: run the integrity check first), the
protection and both states: archived and trashed records become ordinary visible records again.

Upgrading again after a downgrade runs the same marking: every project stored at that moment
becomes 'research', including the projects created after the first upgrade, whatever protection
they had (none, or 'user'); only names with "E2E" are left out. The migration cannot tell them
apart, since the downgrade dropped the columns that said so. Before a downgrade, save the
protections (`SELECT id, protection, protection_reason FROM projects`, or
`python -m scripts.protect_project --list`) and set them back after the new upgrade
(docs/van-hanh.md, section 8.6). The first upgrade is unchanged by this note.

On PostgreSQL every step is an ALTER in place. SQLite (tests only) rebuilds `projects` to add its
check constraints, so run it there with foreign keys off, or the rebuild cascades to the rows that
reference the table (tests/test_migration_0014.py does).
"""

import sqlalchemy as sa
from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None

RESEARCH_REASON = "Dữ liệu có trước ngày 15/12/2026 — hồ sơ thực nghiệm của đề án"
TEST_MARKER = "E2E"
STATE_TABLES = ("projects", "source_snapshots", "scans")


def _protect_existing_projects() -> None:
    connection = op.get_bind()
    projects = sa.table(
        "projects",
        sa.column("id", sa.Uuid()),
        sa.column("name", sa.String()),
        sa.column("protection", sa.String()),
        sa.column("protection_reason", sa.Text()),
    )
    research = [
        row.id
        for row in connection.execute(sa.select(projects.c.id, projects.c.name))
        if TEST_MARKER not in (row.name or "")
    ]
    for start in range(0, len(research), 500):
        connection.execute(
            projects.update()
            .where(projects.c.id.in_(research[start : start + 500]))
            .values(protection="research", protection_reason=RESEARCH_REASON)
        )


def upgrade() -> None:
    for table in STATE_TABLES:
        with op.batch_alter_table(table) as batch:
            batch.add_column(sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True))
            batch.add_column(sa.Column("trashed_at", sa.DateTime(timezone=True), nullable=True))
    with op.batch_alter_table("projects") as batch:
        batch.add_column(sa.Column("protection", sa.String(length=16), nullable=True))
        batch.add_column(sa.Column("protection_reason", sa.Text(), nullable=True))
        batch.create_check_constraint(
            "ck_project_protection", "protection IS NULL OR protection IN ('research', 'user')"
        )
        batch.create_check_constraint(
            "ck_project_protected_not_trashed", "protection IS NULL OR trashed_at IS NULL"
        )
    _protect_existing_projects()
    op.create_table(
        "storage_deletions",
        sa.Column("bucket", sa.String(length=255), nullable=False),
        sa.Column("key", sa.Text(), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("origin", sa.Text(), nullable=False),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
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
        sa.CheckConstraint("kind IN ('object', 'prefix')", name="ck_storage_deletion_kind"),
        sa.CheckConstraint("attempts >= 0", name="ck_storage_deletion_attempts"),
        sa.PrimaryKeyConstraint("id", name="storage_deletions_pkey"),
    )


def downgrade() -> None:
    op.drop_table("storage_deletions")
    with op.batch_alter_table("projects") as batch:
        batch.drop_constraint("ck_project_protected_not_trashed", type_="check")
        batch.drop_constraint("ck_project_protection", type_="check")
        batch.drop_column("protection_reason")
        batch.drop_column("protection")
    for table in STATE_TABLES:
        with op.batch_alter_table(table) as batch:
            batch.drop_column("trashed_at")
            batch.drop_column("archived_at")
