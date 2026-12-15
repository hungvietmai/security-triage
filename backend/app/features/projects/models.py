from sqlalchemy import CheckConstraint, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.core.models import Identity, Lifecycle

# research: the thesis's experiment records, set by migration 0014 and never changed through the
# API; user: protection the user set and may remove. Both refuse the trash and permanent deletion
# for the project and everything in it; archiving stays allowed.
PROTECTIONS = ("research", "user")


class Project(Identity, Lifecycle, Base):
    __tablename__ = "projects"
    __table_args__ = (
        CheckConstraint(
            "protection IS NULL OR protection IN ('research', 'user')", name="ck_project_protection"
        ),
        # Protected data is never in the trash, whatever path wrote the row.
        CheckConstraint(
            "protection IS NULL OR trashed_at IS NULL", name="ck_project_protected_not_trashed"
        ),
    )

    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str | None] = mapped_column(Text)
    protection: Mapped[str | None] = mapped_column(String(16))
    protection_reason: Mapped[str | None] = mapped_column(Text)
