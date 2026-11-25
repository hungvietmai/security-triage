"""Allow the disposition `out_of_scope`: a unit outside its family's declared review scope.

Such a unit keeps its alerts and evidence and stays traceable to the original SARIF results, but
it is neither in the review list nor filtered by evidence (app/triage/review_scope.py). No stored
row changes on upgrade. A downgrade returns those units to the review list, the only disposition
the older schema has for a unit no evidence filtered.
"""

from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_unit_assessment_disposition", "unit_assessments", type_="check")
    op.create_check_constraint(
        "ck_unit_assessment_disposition",
        "unit_assessments",
        "disposition IN ('review', 'filtered', 'out_of_scope')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_unit_assessment_disposition", "unit_assessments", type_="check")
    op.execute(
        "UPDATE unit_assessments SET disposition = 'review' WHERE disposition = 'out_of_scope'"
    )
    op.create_check_constraint(
        "ck_unit_assessment_disposition",
        "unit_assessments",
        "disposition IN ('review', 'filtered')",
    )
