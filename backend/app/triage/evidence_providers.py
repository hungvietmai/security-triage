"""Per-family evidence providers behind the shared safety policy.

The SHARED part (states, modes, fail-closed rules) is `app.triage.safety_policy`. What counts
as evidence differs by family (a command, an SQL text, a path, an HTML sink, a URL), so each
family and language gets one provider with one interface: from a unit's stored assessment, the
status of the steps its rules read, its file coverage and an optional `EvidenceContext` (the
unit's record and readers of the snapshot's text), return `UnitEvidence`. A provider that reads
anything beyond the stored record writes what it read as a versioned proof
(`UnitEvidence.proofs`, made by `app.triage.source_facts`), which is stored with the decision:
every fact is `proven` with its file and line, `unknown`, or `not_passed`. Nothing is written
into a historical record and nothing a record lacks is inferred for it.

Providers this checkout ships (`provider_for`); every other cell gets `NotEnoughEvidence`:

- CWE-78 Python, `command-evidence-py-v3`: the read-time derivation of P0
  (`filter_assumptions`) with the STRICT reading and the CLOSED program table
  (`exec-forms-closed-v1`), and the three execution channels of a G8 call (`argv-inputs-v2`):
  a channel that is `unknown` keeps the unit (`execution_inputs_not_recorded`); a channel that
  is `not_passed` is inherited from the parent process, which is not a proven value, so the
  unit is conditional on `working_directory_inherited` or `standard_input_inherited`.
- CWE-78 JavaScript, `recorded-assumptions-v1`: nothing. Rules G4 and G5 store no command.
- CWE-22 Python, `path-evidence-py-v2`: what the ledger records, and `path-normalisation-v1`:
  the assumption `filesystem_links_trusted` stays unless the value at the sink is proven to come
  from a link-resolving normalisation; `working_directory_trusted` stays unless the compared
  root is proven absolute. Unknown discharges nothing.
- CWE-22 JavaScript, `path-evidence-js-v2`: what rule G6 records (its declared assumption
  A-OPERATOR is `environment_trusted` and `working_directory_trusted`), and
  `upload-destination-v1`: `working_directory_trusted` is discharged only when every upload
  destination of the snapshot is proven absolute, `environment_trusted` only when none reads
  the process environment.
- CWE-89 Python, `sql-evidence-py-v1`: what rule G10's proof records (experimental member
  only); for a unit the rules KEPT, `sql-environment-values-v1` shows when it would be safe
  under `environment_trusted` (every outside value of the SQL text is read from the process
  environment). Shown only: the policy never filters a unit the rules kept.
- CWE-79, CWE-918, CWE-89 JavaScript, `not-enough-evidence-v1`: nothing; no rule filters.

`register` adds or replaces a provider, so a later round can add one without touching the
policy. Pure: no I/O of its own; the snapshot's text comes through the context's readers.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Protocol

from app.triage import exec_forms, filter_assumptions, source_facts
from app.triage.safety_policy import (
    COMMAND_RULES,
    CONDITIONAL,
    KEEP,
    NOT_ENOUGH_EVIDENCE,
    RUNTIME,
    STUB_DERIVATION,
    TypedAssumption,
    UnitEvidence,
    derive_stub,
    evidence_from_view,
    filtering_rules,
    rule_decision_of,
)

NO_PROVIDER_GAP: Final = "family_has_no_evidence_provider"
INPUTS_PROOF: Final = source_facts.ARGV_INPUTS
INPUT_KEYWORDS: Final = source_facts.CHANNELS
FILESYSTEM_LINKS: Final = "filesystem_links_trusted"
WORKING_DIRECTORY: Final = "working_directory_trusted"
ENVIRONMENT: Final = "environment_trusted"
WORKING_DIRECTORY_INHERITED: Final = "working_directory_inherited"
STANDARD_INPUT_INHERITED: Final = "standard_input_inherited"
_CONSTANT_ARGV: Final = "G8_CONSTANT_ARGV"
_ARGV_PROOF: Final = "constant_argv_v1"
_LITERAL_COMMAND: Final = "G2_LITERAL_COMMAND"
# The rules whose proof names one call and so lets the call's channels be read again.
_CHANNEL_PROOFS: Final = {_CONSTANT_ARGV: _ARGV_PROOF, _LITERAL_COMMAND: "whole_command_literal_v1"}
_G1: Final = "G1_CODEQL_SAFETY_EVIDENCE"
_G6: Final = "G6_JS_SERVER_CHOSEN_PATH"


@dataclass(frozen=True, slots=True)
class EvidenceContext:
    """What a provider may read beyond the stored assessment."""

    # The unit's stored record (`units.json`): its path and spans.
    unit: Mapping[str, Any] | None = None
    # The snapshot's text of a file, line endings as on disk; None when it cannot be read.
    read_text: Callable[[str], str | None] | None = None
    # The text of every source file of the cell's language (path -> text).
    read_all: Callable[[], Mapping[str, str]] | None = None

    def text_of_unit(self) -> tuple[str | None, str | None]:
        path = self.unit.get("path") if self.unit is not None else None
        if not isinstance(path, str) or self.read_text is None:
            return (path if isinstance(path, str) else None), None
        return path, self.read_text(path)


@dataclass(frozen=True, slots=True)
class Facts:
    """What a provider read from the source for one unit."""

    # Execution inputs still not established; None: the view's own list applies.
    unrecorded: Sequence[str] | None = None
    proofs: Sequence[Mapping[str, Any]] = ()
    # Assumptions the facts add (items of the view's shape) and assumption IDs they discharge.
    assume: Sequence[Mapping[str, Any]] = ()
    discharge: frozenset[str] = frozenset()


class EvidenceProvider(Protocol):
    """One family's reading of the evidence behind a unit's filter decision."""

    @property
    def name(self) -> str: ...

    def derive(
        self,
        assessment: Mapping[str, Any],
        *,
        steps: Mapping[str, str],
        file_analysed: bool | None,
        context: EvidenceContext | None = None,
    ) -> UnitEvidence: ...


@dataclass(frozen=True, slots=True)
class NotEnoughEvidence:
    """The provider of a family whose rules record no evidence state: nothing is established."""

    name: str = "not-enough-evidence-v1"

    def derive(
        self,
        assessment: Mapping[str, Any],
        *,
        steps: Mapping[str, str],
        file_analysed: bool | None,
        context: EvidenceContext | None = None,
    ) -> UnitEvidence:
        return UnitEvidence(
            unit_id=str(assessment.get("unit_id")),
            rule_decision=rule_decision_of(assessment),
            rules=filtering_rules(assessment),
            modelled=True,
            state=NOT_ENOUGH_EVIDENCE,
            gaps=(NO_PROVIDER_GAP,),
            proof_stored=True,
            steps=dict(steps),
            file_analysed=file_analysed,
        )


@dataclass(frozen=True, slots=True)
class StubProvider:
    name: str = STUB_DERIVATION

    def derive(
        self,
        assessment: Mapping[str, Any],
        *,
        steps: Mapping[str, str],
        file_analysed: bool | None,
        context: EvidenceContext | None = None,
    ) -> UnitEvidence:
        return derive_stub(assessment, steps=steps, file_analysed=file_analysed)


# A read-time derivation: (adjudication record, disposition, family) -> view.
DeriveView = Callable[..., Mapping[str, Any]]
ReadFacts = Callable[[Mapping[str, Any], Mapping[str, Any], EvidenceContext | None], Facts]
ExplainKept = Callable[[Mapping[str, Any], EvidenceContext | None], UnitEvidence | None]


def _assumption(
    identifier: str, statement: str, rule: str, applies_to: str, derived_from: str
) -> dict[str, Any]:
    return {
        "id": identifier,
        "category": RUNTIME,
        "statement": statement,
        "rule": rule,
        "applies_to": applies_to,
        "derived_from": derived_from,
    }


def _with_facts(view: Mapping[str, Any], facts: Facts) -> Mapping[str, Any]:
    """The view after the facts: assumptions added and discharged, the state told again."""
    if not facts.assume and not facts.discharge:
        return view
    assumptions = [
        item for item in view.get("assumptions") or [] if item.get("id") not in facts.discharge
    ]
    known = {item.get("id") for item in assumptions}
    assumptions += [dict(item) for item in facts.assume if item.get("id") not in known]
    state = view.get("state")
    if state in (filter_assumptions.SAFE_ON_EVIDENCE, filter_assumptions.CONDITIONAL):
        state = (
            filter_assumptions.CONDITIONAL if assumptions else filter_assumptions.SAFE_ON_EVIDENCE
        )
    return {**view, "state": state, "assumptions": assumptions}


@dataclass(frozen=True, slots=True)
class ViewProvider:
    """A provider built on a derivation that returns the filter-assumptions-v1 view."""

    name: str
    family: str
    derive_view: DeriveView
    # Assumption ID -> whether its safety condition was verified here. The view has no such
    # notion, so by default no condition is credited.
    conditions: Callable[[Mapping[str, Any]], Mapping[str, bool]] | None = None
    # What the provider reads from the source for a FILTERED unit.
    read_facts: ReadFacts | None = None
    # What the provider can show for a unit the rules KEPT (never a ground to filter).
    explain_kept: ExplainKept | None = None

    def derive(
        self,
        assessment: Mapping[str, Any],
        *,
        steps: Mapping[str, str],
        file_analysed: bool | None,
        context: EvidenceContext | None = None,
    ) -> UnitEvidence:
        view = self.derive_view(
            assessment.get("adjudication"),
            disposition=str(assessment.get("disposition")),
            family=self.family,
        )
        facts = Facts()
        if self.read_facts is not None and view.get("applies", True):
            facts = self.read_facts(assessment, view, context)
            view = _with_facts(view, facts)
        return evidence_from_view(
            assessment,
            view,
            steps=steps,
            file_analysed=file_analysed,
            conditions=self.conditions(view) if self.conditions is not None else None,
            unrecorded_inputs=facts.unrecorded,
            proofs=facts.proofs,
        )


# ------------------------------------------------------------------------- CWE-78 Python

# Runtime assumptions whose safety condition the classifier establishes from the proven command
# itself (the program is named as the assumption says, in a form the table reads), and the two
# the channel reading establishes (the channel is read as not passed at the call).
_ESTABLISHED_BY_THE_FORM: Final = frozenset(
    {
        exec_forms.PROGRAM_SEARCH_PATH,
        exec_forms.INTERPRETER_PATH,
        exec_forms.MODULE_SEARCH_PATH,
        exec_forms.EXECUTED_FILE,
        exec_forms.PACKAGE_SOURCE,
        exec_forms.ENVIRONMENT,
        exec_forms.SHELL_RUNTIME,
        WORKING_DIRECTORY_INHERITED,
        STANDARD_INPUT_INHERITED,
    }
)


def _command_view(adjudication: Any, *, disposition: str, family: str) -> Mapping[str, Any]:
    """The P0 view of a CWE-78 Python decision, strict reading and closed program table."""
    view = filter_assumptions.derive(
        adjudication,
        disposition=disposition,
        family=family,
        reading="strict",
        programs=exec_forms.CLOSED_TABLE,
    )
    gaps = {str(gap.get("id")) for gap in view.get("gaps") or []}
    commands = COMMAND_RULES & {str(rule) for rule in view.get("rules") or []}
    return {
        **view,
        # None: the decision proves no command. Otherwise: whether every program was in a table.
        "program_classified": (exec_forms.PROGRAM_NOT_IN_TABLE not in gaps) if commands else None,
    }


def _established(view: Mapping[str, Any]) -> Mapping[str, bool]:
    """The runtime assumptions of a view without a gap: their condition holds as recorded."""
    if view.get("gaps"):
        return {}
    return {
        str(item.get("id")): True
        for item in view.get("assumptions") or []
        if item.get("category") == RUNTIME
    }


def _command_conditions(view: Mapping[str, Any]) -> Mapping[str, bool]:
    return {
        name: met for name, met in _established(view).items() if name in _ESTABLISHED_BY_THE_FORM
    }


def read_argv_inputs(
    assessment: Mapping[str, Any], view: Mapping[str, Any], context: EvidenceContext | None
) -> Facts:
    """`argv-inputs-v2`: the `cwd`, `stdin` and `input` of the call a G8 or G2 proof is about.

    A G2 proof (`whole_command_literal_v1`) names the call but records no channel; the call it
    accepts passes none of them, and this reading says so, or keeps the unit when it cannot read
    the call again. Either way the decision only gains conditions: it can keep more units.
    """
    rules = {str(rule) for rule in view.get("rules") or []}
    rule = next((name for name in _CHANNEL_PROOFS if name in rules), None)
    if rule is None:
        return Facts()
    record = assessment.get("adjudication") or {}
    stored = next(
        (
            item
            for item in record.get("evidence") or []
            if isinstance(item, Mapping)
            and item.get("rule") == rule
            and item.get("id") == _CHANNEL_PROOFS[rule]
            and item.get("tool") != "bandit"
        ),
        None,
    )
    path, source = context.text_of_unit() if context is not None else (None, None)
    proof = source_facts.argv_channels(stored, path, source, exact_span=rule == _LITERAL_COMMAND)
    channels: Mapping[str, Mapping[str, Any]] | None = proof.get("channels")
    if channels is None:
        # The call could not be read again: no channel is established.
        return Facts(unrecorded=INPUT_KEYWORDS, proofs=(proof,))
    unknown = tuple(
        name for name in INPUT_KEYWORDS if channels[name]["state"] == source_facts.UNKNOWN
    )
    where = f"{proof['path']}:{proof['sink_span'].get('startLine')}"
    assume: list[dict[str, Any]] = []
    if channels["cwd"]["state"] == source_facts.NOT_PASSED:
        assume.append(
            _assumption(
                WORKING_DIRECTORY_INHERITED,
                "Lời gọi không truyền `cwd`: tiến trình con thừa hưởng thư mục làm việc của tiến "
                "trình cha, một giá trị không được chứng minh.",
                rule,
                where,
                INPUTS_PROOF,
            )
        )
    if all(channels[name]["state"] == source_facts.NOT_PASSED for name in ("stdin", "input")):
        assume.append(
            _assumption(
                STANDARD_INPUT_INHERITED,
                "Lời gọi không truyền `stdin` hay `input`: tiến trình con thừa hưởng đầu vào chuẩn "
                "của tiến trình cha, một giá trị không được chứng minh.",
                rule,
                where,
                INPUTS_PROOF,
            )
        )
    return Facts(unrecorded=unknown, proofs=(proof,), assume=assume)


COMMAND_INJECTION_PYTHON: Final = ViewProvider(
    name="command-evidence-py-v3",
    family="command-injection",
    derive_view=_command_view,
    conditions=_command_conditions,
    read_facts=read_argv_inputs,
)


# ------------------------------------------------------------------------- other families


def _recorded_view(adjudication: Any, *, disposition: str, family: str) -> Mapping[str, Any]:
    """The P0 view of a decision of another family, exactly as its stored record gives it."""
    return filter_assumptions.derive(adjudication, disposition=disposition, family=family)


def _recorded(family: str) -> ViewProvider:
    """The provider of a family whose rules store proofs (G4, G5): what the record holds.

    It credits no safety condition: a decision that rests on a runtime assumption is kept in the
    cautious mode, and in the trusted mode too until a provider can establish its condition.
    """
    return ViewProvider(name="recorded-assumptions-v1", family=family, derive_view=_recorded_view)


def read_path_normalisation(
    assessment: Mapping[str, Any], view: Mapping[str, Any], context: EvidenceContext | None
) -> Facts:
    """CWE-22 Python, rule G1: what the source shows of the normalisation and of the root."""
    if _G1 not in (view.get("rules") or []):
        return Facts()
    unit = context.unit if context is not None else None
    _, source = context.text_of_unit() if context is not None else (None, None)
    proof = source_facts.path_normalisation(unit, source)
    normalisation = (proof.get("normalisation") or {}).get("state", source_facts.UNKNOWN)
    root = (proof.get("root") or {}).get("state", source_facts.UNKNOWN)
    assume: list[dict[str, Any]] = []
    if normalisation != source_facts.LINK_RESOLVING:
        assume.append(
            _assumption(
                FILESYSTEM_LINKS,
                "Dưới thư mục gốc không có liên kết (symlink, junction) do kẻ tấn công tạo: phép "
                "chuẩn hóa đường dẫn trước phép kiểm chứa không được chứng minh là có phân giải "
                f"liên kết (đọc từ mã nguồn: {normalisation}).",
                _G1,
                "phép chuẩn hóa đường dẫn trước phép kiểm chứa trong thư mục gốc",
                source_facts.PATH_NORMALISATION,
            )
        )
    if root != source_facts.ABSOLUTE:
        assume.append(
            _assumption(
                WORKING_DIRECTORY,
                "Thư mục gốc dùng để so sánh không được chứng minh là đường dẫn tuyệt đối, nên phụ "
                f"thuộc thư mục làm việc của tiến trình (đọc từ mã nguồn: {root}).",
                _G1,
                "thư mục gốc của phép kiểm chứa",
                source_facts.PATH_NORMALISATION,
            )
        )
    return Facts(proofs=(proof,), assume=assume)


def read_upload_destination(
    assessment: Mapping[str, Any], view: Mapping[str, Any], context: EvidenceContext | None
) -> Facts:
    """CWE-22 JavaScript, rule G6: where the upload destinations of the snapshot start."""
    if _G6 not in (view.get("rules") or []):
        return Facts()
    if context is None or context.read_all is None:
        unread = {"id": source_facts.UPLOAD_DESTINATION, "not_read": "source_not_available"}
        return Facts(proofs=(unread,))
    proof = source_facts.upload_destinations(context.read_all())
    root = proof["destination_root"]["state"]
    discharge: set[str] = set()
    if proof["reads_environment"] is False:
        discharge.add(ENVIRONMENT)
        if root == source_facts.ABSOLUTE:
            discharge.add(WORKING_DIRECTORY)
    return Facts(proofs=(proof,), discharge=frozenset(discharge))


def explain_kept_sql(
    assessment: Mapping[str, Any], context: EvidenceContext | None
) -> UnitEvidence | None:
    """CWE-89 Python: a unit the rules kept whose every outside value is an environment read."""
    if context is None or rule_decision_of(assessment) != KEEP:
        return None
    _, source = context.text_of_unit()
    proof = source_facts.sql_environment_values(context.unit, source)
    if proof is None:
        return None
    lines = ", ".join(str(value["line"]) for value in proof["values"])
    return UnitEvidence(
        unit_id=str(assessment.get("unit_id")),
        rule_decision=KEEP,
        modelled=True,
        state=CONDITIONAL,
        assumptions=(
            TypedAssumption(
                id=ENVIRONMENT,
                category=RUNTIME,
                applies_to=f"{proof['path']}:{lines}",
                condition_met=True,
            ),
        ),
        proof_stored=True,
        proofs=(proof,),
    )


PATH_TRAVERSAL_PYTHON: Final = ViewProvider(
    name="path-evidence-py-v2",
    family="path-traversal",
    derive_view=_recorded_view,
    conditions=_established,
    read_facts=read_path_normalisation,
)
# Rule G6 records A-OPERATOR as declared; P0 types it as two runtime assumptions.
PATH_TRAVERSAL_JAVASCRIPT: Final = ViewProvider(
    name="path-evidence-js-v2",
    family="path-traversal",
    derive_view=_recorded_view,
    conditions=_established,
    read_facts=read_upload_destination,
)
SQL_INJECTION_PYTHON: Final = ViewProvider(
    name="sql-evidence-py-v1",
    family="sql-injection",
    derive_view=_recorded_view,
    explain_kept=explain_kept_sql,
)

_DEFAULT: Final = NotEnoughEvidence()
_BUILT_IN: Final[Mapping[tuple[str, str], EvidenceProvider]] = {
    ("command-injection", "python"): COMMAND_INJECTION_PYTHON,
    ("command-injection", "javascript"): _recorded("command-injection"),
    ("path-traversal", "python"): PATH_TRAVERSAL_PYTHON,
    ("path-traversal", "javascript"): PATH_TRAVERSAL_JAVASCRIPT,
    # The family name the older composites give the same JavaScript queries.
    ("path-traversal-js", "javascript"): PATH_TRAVERSAL_JAVASCRIPT,
    ("sql-injection", "python"): SQL_INJECTION_PYTHON,
}
_PROVIDERS: dict[tuple[str, str], EvidenceProvider] = dict(_BUILT_IN)


def register(family: str, language: str, provider: EvidenceProvider) -> None:
    """Make `provider` the evidence provider of one cell (family and language)."""
    _PROVIDERS[(family, language)] = provider


def unregister(family: str, language: str) -> None:
    """Remove a registered provider; the cell gets back the built-in one, if any."""
    _PROVIDERS.pop((family, language), None)
    built_in = _BUILT_IN.get((family, language))
    if built_in is not None:
        _PROVIDERS[(family, language)] = built_in


def provider_for(family: str, language: str) -> EvidenceProvider:
    """The registered provider of the cell, else the one that establishes nothing."""
    return _PROVIDERS.get((family, language), _DEFAULT)
