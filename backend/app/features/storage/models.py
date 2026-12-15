"""Objects to remove from the object store after a permanent deletion (an outbox).

A permanent deletion removes the database rows and adds one row here per object or per key
prefix whose data went with them, in the same transaction. After the commit the objects are
removed and their rows deleted; a removal that fails keeps its row, with the error and the number
of attempts, and is tried again (app.workflows.data_lifecycle.outbox). A crash between the commit
and the removal therefore leaves a record that is retried, never an object that no row names and
no row that names a missing object.

`not_before` delays a removal: the second sweep of a deleted scan's folder waits until a worker
that held the scan can no longer be uploading into it (migration 0015).
"""

from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.core.models import Identity

# object: exactly `key`; prefix: every object whose key starts with `key` (a scan's folder).
DELETION_KINDS = ("object", "prefix")


class StorageDeletion(Identity, Base):
    __tablename__ = "storage_deletions"
    __table_args__ = (
        CheckConstraint("kind IN ('object', 'prefix')", name="ck_storage_deletion_kind"),
        CheckConstraint("attempts >= 0", name="ck_storage_deletion_attempts"),
    )

    bucket: Mapped[str] = mapped_column(String(255))
    key: Mapped[str] = mapped_column(Text)
    kind: Mapped[str] = mapped_column(String(16))
    # What was deleted, e.g. "scan 3f2c…": for the integrity report and the log.
    origin: Mapped[str] = mapped_column(Text)
    attempts: Mapped[int] = mapped_column(default=0, server_default="0")
    last_error: Mapped[str | None] = mapped_column(Text)
    # Not removed before this time (None: at once).
    not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
