"""A reviewer's verdicts on the location units of a scan (the review sheet).

Kept apart from everything the analysis writes: no filter decision, list, priority, SARIF
suppression or evaluator reads this table. A verdict is a person's conclusion about an alert,
never evidence and never a label of a research protocol.

Rows are only ever added: the newest row of a (scan, unit key) pair is the current verdict and the
older rows are its history. A verdict names its unit by `unit_key`, not by the unit's id, so it
survives a scan whose units are written again (persistence replaces a scan's units as a whole).
"""

import uuid

from sqlalchemy import CheckConstraint, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.core.models import Identity

VERDICTS = ("confirmed", "false_positive", "uncertain")


class UnitReview(Identity, Base):
    __tablename__ = "unit_reviews"
    __table_args__ = (
        CheckConstraint(
            "verdict IN ('confirmed', 'false_positive', 'uncertain')", name="ck_unit_review_verdict"
        ),
        Index("ix_unit_reviews_scan_unit_key", "scan_id", "unit_key"),
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), index=True
    )
    unit_key: Mapped[str] = mapped_column(String(160))
    # confirmed: the reviewer judges the alert a real weakness; false_positive: not one;
    # uncertain: looked at, no conclusion yet.
    verdict: Mapped[str] = mapped_column(String(24))
    note: Mapped[str | None] = mapped_column(Text)
    # Free text: the application has no accounts, so this is what the reviewer typed.
    reviewer: Mapped[str | None] = mapped_column(String(120))
