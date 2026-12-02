"""Response of the read-only view of a unit's filter assumptions (filter-assumptions-v1)."""

import uuid
from typing import Literal

from pydantic import BaseModel, Field

from app.workflows.scans.schemas import Disposition

FilterState = Literal["safe_on_evidence", "conditional", "not_enough_evidence"]
Reading = Literal["posix", "strict"]


class AssumptionItem(BaseModel):
    """One typed assumption or gap, and the stored field or command word it comes from."""

    id: str = Field(description="Type from the closed vocabulary of filter-assumptions-v1")
    category: str = Field(description="runtime, model or evidence")
    statement: str
    rule: str = Field(description="The filter rule whose evidence it concerns")
    applies_to: str = Field(description="The word of the command, field or value it is about")
    derived_from: str = Field(description="The stored field it was read from")


class CheckedCondition(BaseModel):
    """A condition the rule's evidence checked on the code (G6: checked_by_query)."""

    source_id: str
    statement: str | None
    derived_from: str


class WeaknessScope(BaseModel):
    rule: str
    cwe: str
    extent: str = Field(description="call, file or analysed_program")
    assessed: str = Field(description="What the rule's evidence shows")
    not_assessed: list[str] = Field(description="Related weaknesses the rule does not assess")


class ValidityScope(BaseModel):
    extent: str = Field(description="call, file or analysed_program")
    run: str = Field(description="this_run: the evidence holds for the run that produced it")
    partial_run: bool
    unanalysed_files: list[str]
    not_recorded: list[str] = Field(
        description="Keyword arguments a proof accepted without recording their value"
    )


class EvidenceRef(BaseModel):
    rule: str | None
    tool: str | None
    kind: str | None


class UnitAssumptions(BaseModel):
    """What a unit's filter decision rests on, derived at read time from the stored record.

    Nothing is stored and no decision changes. `state` is set only for a filtered unit whose
    rules the derivation models: safe_on_evidence (no assumption, no gap), conditional
    (assumptions only) or not_enough_evidence (a gap; this does not mean unsafe).
    """

    unit_id: uuid.UUID
    disposition: Disposition
    version: str
    forms_version: str
    reading: Reading
    applies: bool = Field(description="False when the unit is not filtered")
    modelled: bool = Field(description="False when a filter rule is outside the vocabulary")
    state: FilterState | None
    rules: list[str]
    family: str | None
    weakness_scope: list[WeaknessScope]
    validity_scope: ValidityScope | None
    evidence: list[EvidenceRef]
    assumptions: list[AssumptionItem]
    gaps: list[AssumptionItem]
    checked: list[CheckedCondition]
    forms: list[str] = Field(description="Command forms recognised (exec-forms-v1)")
    recorded_marker: list[str] | None = Field(
        description="The decision's stored `assumptions` marker, shown as stored and not used"
    )
    kept_because: list[str] = Field(description="Why a unit that is not filtered was kept")
