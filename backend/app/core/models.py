"""Column types and mixins shared by every feature's models."""

import uuid
from datetime import datetime

from sqlalchemy import JSON, DateTime, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

# JSONB on PostgreSQL; plain JSON keeps SQLite unit tests working.
JSON_VALUE = JSON().with_variant(JSONB(), "postgresql")


class Identity:
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class Lifecycle:
    """Where a stored record stands for the user (migration 0014; app.core.lifecycle).

    Each timestamp is set only on the record the user acted on: an item is shown when neither it
    nor any record it belongs to is archived or in the trash, so moving a project to the trash
    hides its snapshots and scans without writing them, and restoring it brings back exactly what
    went with it. `archived_at`: kept and restorable, hidden from default lists and statistics.
    `trashed_at`: in the trash (soft delete), hidden everywhere except the trash list.
    """

    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    trashed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
