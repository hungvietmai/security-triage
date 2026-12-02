"""Shared safety policy and the two threat-model modes of NEW cell configurations.

shared-safety-v1. Pure, stdlib only. Applied only by a cell that names it
(`app.scanners.cells`); no existing profile goes through this module.

The policy never filters anything by itself. It takes, for one unit, what the member's rules
decided and what the evidence behind that decision is (`UnitEvidence`), and answers whether a
unit the rules FILTERED may stay filtered. Everything else is kept:

1. A confirmed flaw site is never filtered (an optional input, absent by default; see below).
2. A rule the evidence derivation does not model is not trusted.
3. A rule decision with no stored proof fails closed (today: every decision of rule G9, some of
   G4): the unit stays.
4. A proof that does not store the command it proved constant (G9, G4, G5), a conclusion that
   depends on `cwd`, `stdin` or `input` when the proof accepted them without recording them
   (G8: no condition is credited that the record does not contain), and a program outside the
   classifier's closed table are all "not enough evidence": the default "a direct PATH program
   whose arguments need no look" is not accepted.
5. An analysis step the filtering rule needs that did not complete is never evidence of safety.
   A partial step counts only when the unit's file is known to have been analysed.
6. "No flow found" is never evidence of safety.
7. Evidence state "not enough evidence" is never filtered, in either mode.
8. "Safe on evidence" (no assumption, no gap) stays filtered in both modes.
9. The threat-model modes are about the RUNTIME (PATH, the interpreter, the environment, the
   working directory, links in the file system). An assumption of another category (a model
   the rule declares, a limit of its evidence) is read as the cell declares it
   (`analysis_assumptions`): `blocking`, the default, makes the unit conditionally safe like
   any other assumption; `recorded`, used only when a cell declares it, keeps it with the
   decision as one of the rule's own conditions. A unit that rests on such conditions only
   stays filtered, but it is CONDITIONAL, never "safe on evidence"
   (`conditional_under_recorded_rule_conditions`), and is counted apart everywhere.
10. "Conditionally safe" depends on the mode:
   - cautious (the default of new configurations): PATH, the interpreter and the runtime
     environment are not assumed trusted; the unit is KEPT and shown with its assumptions;
   - trusted-environment (opt-in): the unit stays filtered only when EVERY assumption it needs is
     declared by the cell, has a stated basis and its safety condition is met.
11. No assumption about the runtime fixes what a task runner, a relative script, a program
    read from standard input or an interpreter running a module of the project executes: such
    a form of execution is not enough evidence in BOTH modes, whatever is declared.

Confirmed flaw sites: the pipeline is never told which sites the labels confirm. The input exists
for a deployment that holds such knowledge; an evaluation replay leaves it out and uses
`confirmed_site_violations`, which only LISTS the confirmed sites that ended filtered.

What the real evidence derivation must supply is `UnitEvidence`, field by field; `derive_stub`
is a stand-in that models no rule, so a cell using it filters nothing.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

VERSION: Final = "shared-safety-v1"
STUB_DERIVATION: Final = "stub-v0"

CAUTIOUS: Final = "cautious"
TRUSTED_ENVIRONMENT: Final = "trusted-environment"
MODES: Final = (CAUTIOUS, TRUSTED_ENVIRONMENT)

# Evidence states (the names of filter-assumptions-v1, the derivation awaiting selection).
SAFE_ON_EVIDENCE: Final = "safe_on_evidence"
CONDITIONAL: Final = "conditional"
NOT_ENOUGH_EVIDENCE: Final = "not_enough_evidence"
STATES: Final = (SAFE_ON_EVIDENCE, CONDITIONAL, NOT_ENOUGH_EVIDENCE)

FILTER: Final = "filter"
KEEP: Final = "keep"
FILTERED: Final = "filtered"
KEPT: Final = "kept"

POSITIVE_PROOF: Final = "positive_proof"
ABSENCE_OF_FLOW: Final = "absence_of_flow"

# Decision codes, in the order they are tested.
RULE_KEPT: Final = "rule_kept"
CONFIRMED_FLAW_SITE: Final = "confirmed_flaw_site"
RULE_NOT_MODELLED: Final = "rule_not_modelled"
NO_STORED_PROOF: Final = "no_stored_proof"
COMMAND_NOT_RECORDED: Final = "command_not_recorded"
INPUTS_NOT_RECORDED: Final = "execution_inputs_not_recorded"
PROGRAM_NOT_CLASSIFIED: Final = "program_not_classified"
STEP_INCOMPLETE: Final = "analysis_step_incomplete"
NO_FLOW_IS_NOT_EVIDENCE: Final = "absence_of_flow_is_not_evidence"
INSUFFICIENT: Final = "not_enough_evidence"
SAFE: Final = "safe_on_evidence"
CONDITIONAL_KEPT: Final = "conditionally_safe_kept_in_cautious_mode"
NOT_DECLARED: Final = "assumption_not_declared"
WITHOUT_BASIS: Final = "assumption_without_basis"
CONDITION_NOT_MET: Final = "safety_condition_not_met"
FORM_NOT_COVERED: Final = "assumption_insufficient_for_execution_form"
CONDITIONAL_FILTERED: Final = "conditionally_safe_under_declared_assumptions"
RECORDED_CONDITIONS: Final = "conditional_under_recorded_rule_conditions"
# A unit the rules KEPT whose provider shows that it would be safe under named assumptions:
# kept as the rules decided, shown with the assumptions. The policy never filters it.
RULE_KEPT_CONDITIONAL: Final = "rule_kept_conditionally_safe"
# No removal without a traceable dossier (`workflows/scans/policy_step`): a decision to filter
# is refused when no proof of it names a file and a line, or when the coverage of the analysis
# behind the unit is not known. Both keep the unit; the state is not enough evidence.
EVIDENCE_NOT_TRACEABLE: Final = "removal_refused_code_evidence_not_traceable"
COVERAGE_NOT_KNOWN: Final = "removal_refused_coverage_not_known"
KEPT_CODES: Final = frozenset(
    {
        RULE_KEPT,
        RULE_KEPT_CONDITIONAL,
        EVIDENCE_NOT_TRACEABLE,
        COVERAGE_NOT_KNOWN,
        CONFIRMED_FLAW_SITE,
        RULE_NOT_MODELLED,
        NO_STORED_PROOF,
        COMMAND_NOT_RECORDED,
        INPUTS_NOT_RECORDED,
        PROGRAM_NOT_CLASSIFIED,
        STEP_INCOMPLETE,
        NO_FLOW_IS_NOT_EVIDENCE,
        INSUFFICIENT,
        CONDITIONAL_KEPT,
        NOT_DECLARED,
        WITHOUT_BASIS,
        CONDITION_NOT_MET,
        FORM_NOT_COVERED,
    }
)
FILTERED_CODES: Final = frozenset({SAFE, CONDITIONAL_FILTERED, RECORDED_CONDITIONS})
# The only code under which a filtered unit is "filtered as safe on evidence".
FILTERED_ON_EVIDENCE_CODES: Final = frozenset({SAFE})
# Codes of a unit that is conditionally safe (kept or filtered); every other kept code is
# not enough evidence.
CONDITIONAL_CODES: Final = frozenset(
    {
        CONDITIONAL_KEPT,
        NOT_DECLARED,
        WITHOUT_BASIS,
        CONDITION_NOT_MET,
        CONDITIONAL_FILTERED,
        RECORDED_CONDITIONS,
        RULE_KEPT_CONDITIONAL,
    }
)

# How an assumption that is NOT about the runtime is read (rule 9 of the module docstring).
BLOCKING: Final = "blocking"
RECORDED: Final = "recorded"
ANALYSIS_ASSUMPTIONS: Final = (BLOCKING, RECORDED)
RUNTIME: Final = "runtime"
# Rules that prove a command constant: their program must be in the classifier's table.
COMMAND_RULES: Final = frozenset(
    {
        "G2_LITERAL_COMMAND",
        "G8_CONSTANT_ARGV",
        "G9_CONSTANT_ORIGIN",
        "G4_JS_CONSTANT_COMMAND",
        "G5_JS_CONSTANT_OR_NUMERIC_COMMAND",
    }
)

# Forms of execution for which no assumption about the runtime environment is enough: what runs
# is decided by something the evidence does not hold (the project's configuration, the working
# directory, standard input, the project's own code).
TASK_RUNNER: Final = "task_runner"
RELATIVE_SCRIPT: Final = "relative_script"
PROGRAM_FROM_STDIN: Final = "program_from_stdin"
INTERPRETER_RUNS_PROJECT_CODE: Final = "interpreter_runs_project_code"
FORMS_NO_ASSUMPTION_COVERS: Final = frozenset(
    {TASK_RUNNER, RELATIVE_SCRIPT, PROGRAM_FROM_STDIN, INTERPRETER_RUNS_PROJECT_CODE}
)
# Step statuses that count as a finished analysis.
_COMPLETED: Final = "completed"
_PARTIAL: Final = "partial"


@dataclass(frozen=True, slots=True)
class TypedAssumption:
    """One assumption the conclusion "safe" needs, as the evidence derivation typed it."""

    id: str
    # runtime (the execution environment), model (a model the rule declares), evidence.
    category: str = "runtime"
    # The value the assumption is about (a program name, a module, a variable).
    applies_to: str | None = None
    # Whether the safety condition that makes the assumption sufficient HERE was verified by the
    # derivation. None: not evaluated, which is treated as not met.
    condition_met: bool | None = None


@dataclass(frozen=True, slots=True)
class UnitEvidence:
    """Everything the policy needs to know about one unit. The real derivation fills all of it."""

    unit_id: str
    # What the member's rules decided: FILTER or KEEP.
    rule_decision: str
    # The rule families that refuted the unit's reasons (empty when the rules kept it).
    rules: tuple[str, ...] = ()
    # False when a filtering rule is outside the derivation's model: nothing can be said.
    modelled: bool = True
    # One of STATES, or None when not derived.
    state: str | None = None
    assumptions: tuple[TypedAssumption, ...] = ()
    # Typed gaps: what the stored evidence does not contain although it decides the conclusion.
    gaps: tuple[str, ...] = ()
    # Whether every filtering rule's proof is in the stored record.
    proof_stored: bool = False
    # For a constant-command proof: whether the proven command itself is stored. None: the rule
    # proves something else (a path, an SQL text).
    command_recorded: bool | None = None
    # Call arguments (`cwd`, `stdin`, `input`) the proof accepted without recording them and
    # that nothing established since: not read at all, or read and not constant. Empty when
    # the provider established each of them (absent, or a constant).
    unrecorded_inputs: tuple[str, ...] = ()
    # What the provider itself read to establish a fact the stored record lacks, as versioned
    # proofs; they are stored with the decision.
    proofs: tuple[Mapping[str, Any], ...] = ()
    # Whether the executed program is in the classifier's closed table. None: not a command.
    program_classified: bool | None = None
    # The forms of execution the command has (FORMS_NO_ASSUMPTION_COVERS and any others).
    execution_forms: tuple[str, ...] = ()
    # POSITIVE_PROOF, or ABSENCE_OF_FLOW when the decision rests on a tool finding nothing.
    evidence_kind: str = POSITIVE_PROOF
    # Status of every analysis step and detection source the filtering rules read.
    steps: Mapping[str, str] = field(default_factory=dict)
    # On a partial step: whether the unit's file is known to have been analysed. None: unknown.
    file_analysed: bool | None = None
    # Optional knowledge that this unit is a confirmed flaw site. Absent in evaluation replays.
    confirmed_flaw_site: bool = False


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    unit_id: str
    mode: str
    rule_decision: str
    # FILTERED or KEPT: the final disposition the policy allows.
    decision: str
    code: str
    # The state the evidence provider derived.
    evidence_state: str | None
    # The state the decision rests on (one of STATES), or None for a unit the rules kept.
    state: str | None = None
    # The assumptions shown with the unit: each with whether the cell declared it and its basis.
    assumptions: tuple[dict[str, Any], ...] = ()
    gaps: tuple[str, ...] = ()
    analysis_assumptions: str = BLOCKING
    proofs: tuple[Mapping[str, Any], ...] = ()

    def record(self, *, steps: Mapping[str, str], derivation: str) -> dict[str, Any]:
        """The `cell_policy` entry of an assessment (OUTPUT-SCHEMA.md, section 4)."""
        return {
            "version": VERSION,
            "mode": self.mode,
            "rule_decision": self.rule_decision,
            "evidence_state": self.evidence_state,
            "state": self.state,
            "analysis_assumptions": self.analysis_assumptions,
            "decision": self.decision,
            "code": self.code,
            "assumptions": [dict(item) for item in self.assumptions],
            "gaps": list(self.gaps),
            "proofs": [dict(item) for item in self.proofs],
            "steps": dict(steps),
            "derivation": derivation,
        }


def _shown(
    evidence: UnitEvidence, declared: Mapping[str, str], blocking: bool
) -> tuple[dict[str, Any], ...]:
    return tuple(
        {
            "id": assumption.id,
            "category": assumption.category,
            "applies_to": assumption.applies_to,
            "declared": assumption.id in declared,
            "basis": declared.get(assumption.id) or None,
            "condition_met": assumption.condition_met,
            "blocking": blocking or assumption.category == RUNTIME,
        }
        for assumption in evidence.assumptions
    )


def _incomplete_step(evidence: UnitEvidence) -> bool:
    for status in evidence.steps.values():
        if status == _COMPLETED:
            continue
        if status == _PARTIAL and evidence.file_analysed is True:
            continue
        return True
    return False


def _fail_closed(evidence: UnitEvidence) -> str | None:
    """The first reason, common to both modes, why a filtered unit must be kept; or None."""
    if evidence.confirmed_flaw_site:
        return CONFIRMED_FLAW_SITE
    if not evidence.modelled or not evidence.rules:
        return RULE_NOT_MODELLED
    if not evidence.proof_stored:
        return NO_STORED_PROOF
    if evidence.command_recorded is False:
        return COMMAND_NOT_RECORDED
    if evidence.unrecorded_inputs:
        return INPUTS_NOT_RECORDED
    if FORMS_NO_ASSUMPTION_COVERS & set(evidence.execution_forms):
        # What runs is decided by something no assumption about the runtime fixes.
        return FORM_NOT_COVERED
    if evidence.program_classified is False:
        return PROGRAM_NOT_CLASSIFIED
    if _incomplete_step(evidence):
        return STEP_INCOMPLETE
    if evidence.evidence_kind != POSITIVE_PROOF:
        return NO_FLOW_IS_NOT_EVIDENCE
    if evidence.gaps or evidence.state not in (SAFE_ON_EVIDENCE, CONDITIONAL):
        return INSUFFICIENT
    if evidence.state == CONDITIONAL and not evidence.assumptions:
        # "Conditionally safe" names its assumptions; without a name nothing can be declared.
        return INSUFFICIENT
    return None


def _trusted(assumptions: Sequence[TypedAssumption], declared: Mapping[str, str]) -> str:
    """The code of a conditionally safe unit in the trusted-environment mode."""
    for assumption in assumptions:
        if assumption.id not in declared:
            return NOT_DECLARED
        if not declared[assumption.id].strip():
            return WITHOUT_BASIS
        if assumption.condition_met is not True:
            return CONDITION_NOT_MET
    return CONDITIONAL_FILTERED


def decide(
    evidence: UnitEvidence,
    *,
    mode: str,
    declared: Mapping[str, str] | None = None,
    analysis_assumptions: str = BLOCKING,
) -> PolicyDecision:
    """The final disposition of one unit under `mode`.

    `declared` maps the assumption IDs the cell declares to their stated basis; it is read only
    in the trusted-environment mode. `analysis_assumptions` says how assumptions that are not
    about the runtime are read: BLOCKING or RECORDED (rule 9 of the module docstring).
    """
    if mode not in MODES:
        raise ValueError(f"Unknown threat-model mode: {mode!r}")
    if analysis_assumptions not in ANALYSIS_ASSUMPTIONS:
        raise ValueError(f"Unknown reading of analysis assumptions: {analysis_assumptions!r}")
    known = dict(declared or {}) if mode == TRUSTED_ENVIRONMENT else {}
    shown = _shown(evidence, known, analysis_assumptions == BLOCKING)

    def result(decision: str, code: str) -> PolicyDecision:
        if code == RULE_KEPT:
            state = None
        elif code in CONDITIONAL_CODES:
            state = CONDITIONAL
        elif code in FILTERED_CODES:
            state = SAFE_ON_EVIDENCE
        else:
            state = NOT_ENOUGH_EVIDENCE
        return PolicyDecision(
            unit_id=evidence.unit_id,
            mode=mode,
            rule_decision=evidence.rule_decision,
            decision=decision,
            code=code,
            evidence_state=evidence.state,
            state=state,
            assumptions=shown,
            gaps=evidence.gaps,
            analysis_assumptions=analysis_assumptions,
            proofs=evidence.proofs,
        )

    if evidence.rule_decision != FILTER:
        # The policy only reviews filter decisions; it never filters what the rules kept.
        if evidence.state == CONDITIONAL and evidence.assumptions and not evidence.gaps:
            return result(KEPT, RULE_KEPT_CONDITIONAL)
        return result(KEPT, RULE_KEPT)
    closed = _fail_closed(evidence)
    if closed is not None:
        return result(KEPT, closed)
    if not evidence.assumptions:
        return result(FILTERED, SAFE)
    # A state "safe" that still lists assumptions is read by its assumptions.
    blocking = [
        assumption
        for assumption in evidence.assumptions
        if analysis_assumptions == BLOCKING or assumption.category == RUNTIME
    ]
    if not blocking:
        # Only conditions the rule itself declares, which this cell records as such: the
        # filter stands, as a CONDITIONAL decision.
        return result(FILTERED, RECORDED_CONDITIONS)
    if mode == CAUTIOUS:
        return result(KEPT, CONDITIONAL_KEPT)
    code = _trusted(blocking, known)
    return result(FILTERED if code == CONDITIONAL_FILTERED else KEPT, code)


def decide_both(
    evidence: UnitEvidence,
    *,
    declared: Mapping[str, str] | None = None,
    analysis_assumptions: str = BLOCKING,
) -> dict[str, PolicyDecision]:
    """The unit's disposition in each mode, for a side-by-side reading."""
    return {
        mode: decide(
            evidence, mode=mode, declared=declared, analysis_assumptions=analysis_assumptions
        )
        for mode in MODES
    }


# ------------------------------------------------------------------ the derivation's interface

# Rules whose stored proof does not hold the command they proved constant.
_COMMAND_NOT_STORED: Final = frozenset(
    {"G9_CONSTANT_ORIGIN", "G4_JS_CONSTANT_COMMAND", "G5_JS_CONSTANT_OR_NUMERIC_COMMAND"}
)
# Forms and gaps of the command classifier (exec_forms) -> the forms of execution no runtime
# assumption covers. Keyed on the FORM, never on an assumption: a module the command names
# but does not contain (`python -m module`) and inline code that starts processes make the
# interpreter run code the proof never read, whereas the start-up imports of an interpreter
# are an assumption about its module search path.
_FORM_OF: Final = {
    "indirect_configured_task": TASK_RUNNER,
    "task_runner": TASK_RUNNER,
    "program_relative_path": RELATIVE_SCRIPT,
    "target_relative_to_working_directory": RELATIVE_SCRIPT,
    "program_from_stdin": PROGRAM_FROM_STDIN,
    "inline_code_runs_commands": INTERPRETER_RUNS_PROJECT_CODE,
    "module_run_from_search_path": INTERPRETER_RUNS_PROJECT_CODE,
}


def _execution_forms(names: set[str]) -> tuple[str, ...]:
    mapped = {_FORM_OF[name] for name in names if name in _FORM_OF}
    return tuple(sorted(mapped | (names & FORMS_NO_ASSUMPTION_COVERS)))


_PROOF_IDS: Final = {
    "G2_LITERAL_COMMAND": "whole_command_literal_v1",
    "G8_CONSTANT_ARGV": "constant_argv_v1",
    "G9_CONSTANT_ORIGIN": "const-origin-v1",
}


def rule_decision_of(assessment: Mapping[str, Any]) -> str:
    """FILTER when the member's rules filtered the unit, else KEEP."""
    adjudication = assessment.get("adjudication") or {}
    filtered = assessment.get("disposition") == FILTERED and adjudication.get("status") == FILTERED
    return FILTER if filtered else KEEP


def filtering_rules(assessment: Mapping[str, Any]) -> tuple[str, ...]:
    adjudication = assessment.get("adjudication") or {}
    rules = adjudication.get("rules") or (
        [adjudication["rule"]] if adjudication.get("rule") else []
    )
    return tuple(str(rule) for rule in rules)


def derive_stub(
    assessment: Mapping[str, Any],
    *,
    steps: Mapping[str, str] | None = None,
    file_analysed: bool | None = None,
) -> UnitEvidence:
    """stub-v0: a stand-in for the evidence derivation that models NO rule.

    It reads only what is plainly in the stored record (whether the rules filtered, which rules,
    whether a proof of the project is stored, which facts a proof of that rule never stores) so
    that a kept unit carries a specific code. It derives no state and types no assumption, hence
    every filtered unit is kept with `rule_not_modelled` or an earlier, more specific code.
    """
    decision = rule_decision_of(assessment)
    rules = filtering_rules(assessment)
    record = assessment.get("adjudication") or {}
    evidence = [item for item in record.get("evidence") or [] if isinstance(item, Mapping)]
    stored = decision == FILTER and all(
        any(
            item.get("rule") == rule
            and (rule not in _PROOF_IDS or item.get("id") == _PROOF_IDS[rule])
            for item in evidence
        )
        for rule in rules
    )
    commands = set(rules) & _COMMAND_NOT_STORED
    return UnitEvidence(
        unit_id=str(assessment.get("unit_id")),
        rule_decision=decision,
        rules=rules,
        modelled=False,
        state=None,
        proof_stored=stored,
        command_recorded=False if commands else None,
        steps=dict(steps or {}),
        file_analysed=file_analysed,
    )


def evidence_from_view(
    assessment: Mapping[str, Any],
    view: Mapping[str, Any],
    *,
    steps: Mapping[str, str] | None = None,
    file_analysed: bool | None = None,
    conditions: Mapping[str, bool] | None = None,
    unrecorded_inputs: Sequence[str] | None = None,
    proofs: Sequence[Mapping[str, Any]] = (),
) -> UnitEvidence:
    """Adapter for a derivation that returns the view of filter-assumptions-v1.

    `view` is a mapping with `modelled`, `state`, `rules`, `assumptions` (items with `id`,
    `category`, `applies_to`), `gaps` (items with `id`), `forms` and `validity_scope`
    (`not_recorded`). That view does not say whether a program was found in the classifier's
    table, whether a command proof stores its command, or whether an assumption's safety
    condition holds: until the derivation supplies them (`program_classified`,
    `command_recorded`, `conditions`), they are read as not established. The same holds for
    the call arguments a proof accepted without recording them (`validity_scope.not_recorded`:
    `cwd`, `stdin`, `input`): unless the provider says which of them are still not established
    (`unrecorded_inputs`, empty when it read them all), none is credited.
    """
    decision = rule_decision_of(assessment)
    rules = tuple(str(rule) for rule in view.get("rules") or filtering_rules(assessment))
    gaps = tuple(str(gap.get("id")) for gap in view.get("gaps") or [])
    scope = view.get("validity_scope") or {}
    known = conditions or {}
    classified = view.get("program_classified")
    recorded = view.get("command_recorded")
    forms = tuple(str(form) for form in view.get("forms") or ())
    touched = set(forms) | set(gaps)
    not_recorded = tuple(str(name) for name in scope.get("not_recorded") or ())
    return UnitEvidence(
        unit_id=str(assessment.get("unit_id")),
        rule_decision=decision,
        rules=rules,
        modelled=bool(view.get("modelled")),
        state=view.get("state") if view.get("state") in STATES else None,
        assumptions=tuple(
            TypedAssumption(
                id=str(item.get("id")),
                category=str(item.get("category") or "runtime"),
                applies_to=item.get("applies_to"),
                condition_met=known.get(str(item.get("id"))),
            )
            for item in view.get("assumptions") or []
        ),
        gaps=gaps,
        proof_stored="proof_not_stored" not in gaps and decision == FILTER,
        command_recorded=(
            recorded
            if isinstance(recorded, bool)
            else (False if set(rules) & _COMMAND_NOT_STORED else None)
        ),
        unrecorded_inputs=(not_recorded if unrecorded_inputs is None else tuple(unrecorded_inputs)),
        proofs=tuple(proofs),
        # A command proof whose view does not say the program was found in a table is read
        # as not classified; a decision that proves no command has no program at all.
        program_classified=(
            classified
            if isinstance(classified, bool)
            else (False if set(rules) & COMMAND_RULES else None)
        ),
        execution_forms=_execution_forms(touched),
        evidence_kind=str(view.get("evidence_kind") or POSITIVE_PROOF),
        steps=dict(steps or {}),
        file_analysed=file_analysed,
    )


def confirmed_site_violations(
    units: Sequence[Mapping[str, Any]], sites: Sequence[Mapping[str, Any]]
) -> list[dict[str, Any]]:
    """Every confirmed flaw site that sits in a FILTERED unit: the tier-1 check, after the run.

    `units` are contribution records (or any mapping with `unit_id`, `location` {path,
    start_line, end_line} and `final.disposition`); `sites` have `path`, `start_line` and
    `end_line`. A site and a unit meet when they are in the same file and their line ranges
    overlap. Nothing is changed: a violation is reported, never repaired.
    """
    violations: list[dict[str, Any]] = []
    for site in sites:
        first = int(site["start_line"])
        last = int(site.get("end_line") or first)
        for unit in units:
            location = unit.get("location") or {}
            start = location.get("start_line")
            if location.get("path") != site["path"] or not isinstance(start, int):
                continue
            end = location.get("end_line") or start
            final = (unit.get("final") or {}).get("disposition")
            if start <= last and first <= end and final == FILTERED:
                violations.append(
                    {
                        "path": site["path"],
                        "start_line": first,
                        "end_line": last,
                        "unit_id": unit.get("unit_id"),
                    }
                )
    return violations
