"""The shared safety policy (shared-safety-v1): every branch, in both threat-model modes.

Synthetic fixtures only. Each case states what the member's rules decided and what the evidence
behind the decision is; the policy answers whether a FILTER decision may stand.
"""

import dataclasses
from typing import Any

import pytest

from app.triage import safety_policy as sp

MODES = [sp.CAUTIOUS, sp.TRUSTED_ENVIRONMENT]
PATH = sp.TypedAssumption("program_search_path", "runtime", "git", condition_met=True)
INTERPRETER = sp.TypedAssumption(
    "interpreter_path", "runtime", "sys.executable", condition_met=True
)
DECLARED = {"program_search_path": "operator statement", "interpreter_path": "operator statement"}


def evidence(**changes: Any) -> sp.UnitEvidence:
    """A filtered unit that is safe on evidence, every fact established; `changes` break one."""
    base = sp.UnitEvidence(
        unit_id="u1",
        rule_decision=sp.FILTER,
        rules=("G8_CONSTANT_ARGV",),
        modelled=True,
        state=sp.SAFE_ON_EVIDENCE,
        proof_stored=True,
        command_recorded=True,
        program_classified=True,
        steps={"semgrep-evidence": "completed", "sink-locator": "completed"},
    )
    return dataclasses.replace(base, **changes)


CONDITIONAL: dict[str, Any] = {"state": sp.CONDITIONAL, "assumptions": (PATH,)}
# What must keep a filtered unit in BOTH modes, whatever is declared.
FAIL_CLOSED: dict[str, dict[str, Any]] = {
    sp.CONFIRMED_FLAW_SITE: {"confirmed_flaw_site": True},
    sp.RULE_NOT_MODELLED: {"modelled": False},
    sp.NO_STORED_PROOF: {"proof_stored": False},
    sp.COMMAND_NOT_RECORDED: {"command_recorded": False, "rules": ("G9_CONSTANT_ORIGIN",)},
    sp.INPUTS_NOT_RECORDED: {"unrecorded_inputs": ("cwd",)},
    sp.FORM_NOT_COVERED: {"execution_forms": (sp.TASK_RUNNER,)},
    sp.PROGRAM_NOT_CLASSIFIED: {"program_classified": False},
    sp.STEP_INCOMPLETE: {"steps": {"semgrep-evidence": "failed"}},
    sp.NO_FLOW_IS_NOT_EVIDENCE: {"evidence_kind": sp.ABSENCE_OF_FLOW},
    sp.INSUFFICIENT: {"state": sp.NOT_ENOUGH_EVIDENCE, "gaps": ("indirect_configured_task",)},
}


@pytest.mark.parametrize("mode", MODES)
def test_a_unit_safe_on_evidence_stays_filtered_in_both_modes(mode):
    decision = sp.decide(evidence(), mode=mode, declared=DECLARED)
    assert (decision.decision, decision.code) == (sp.FILTERED, sp.SAFE)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("code", sorted(FAIL_CLOSED))
def test_what_fails_closed_keeps_the_unit_in_both_modes(mode, code):
    for base in ({}, CONDITIONAL):
        unit = evidence(**{**base, **FAIL_CLOSED[code]})
        decision = sp.decide(unit, mode=mode, declared=DECLARED)
        assert (decision.decision, decision.code) == (sp.KEPT, code)


@pytest.mark.parametrize("mode", MODES)
def test_the_policy_never_filters_what_the_rules_kept(mode):
    kept = evidence(rule_decision=sp.KEEP, rules=())
    decision = sp.decide(kept, mode=mode, declared=DECLARED)
    assert (decision.decision, decision.code) == (sp.KEPT, sp.RULE_KEPT)


def test_a_conditionally_safe_unit_is_kept_in_the_cautious_mode_with_its_assumptions_shown():
    decision = sp.decide(evidence(**CONDITIONAL), mode=sp.CAUTIOUS, declared=DECLARED)
    assert (decision.decision, decision.code) == (sp.KEPT, sp.CONDITIONAL_KEPT)
    # The cautious mode declares nothing, whatever the caller passes.
    assert decision.assumptions == (
        {
            "id": "program_search_path",
            "category": "runtime",
            "applies_to": "git",
            "declared": False,
            "basis": None,
            "condition_met": True,
            "blocking": True,
        },
    )
    assert decision.state == sp.CONDITIONAL


def test_the_trusted_mode_filters_only_when_every_assumption_is_declared_with_basis_and_met():
    unit = evidence(state=sp.CONDITIONAL, assumptions=(PATH, INTERPRETER))
    decision = sp.decide(unit, mode=sp.TRUSTED_ENVIRONMENT, declared=DECLARED)
    assert (decision.decision, decision.code) == (sp.FILTERED, sp.CONDITIONAL_FILTERED)
    assert [a["declared"] for a in decision.assumptions] == [True, True]
    assert decision.assumptions[0]["basis"] == "operator statement"


@pytest.mark.parametrize(
    ("declared", "assumption", "code"),
    [
        ({"interpreter_path": "x"}, PATH, sp.NOT_DECLARED),
        ({"program_search_path": "  "}, PATH, sp.WITHOUT_BASIS),
        (DECLARED, dataclasses.replace(PATH, condition_met=None), sp.CONDITION_NOT_MET),
        (DECLARED, dataclasses.replace(PATH, condition_met=False), sp.CONDITION_NOT_MET),
    ],
)
def test_the_trusted_mode_keeps_a_unit_whose_assumption_is_not_acceptable(
    declared, assumption, code
):
    unit = evidence(state=sp.CONDITIONAL, assumptions=(assumption,))
    decision = sp.decide(unit, mode=sp.TRUSTED_ENVIRONMENT, declared=declared)
    assert (decision.decision, decision.code) == (sp.KEPT, code)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("form", sorted(sp.FORMS_NO_ASSUMPTION_COVERS))
def test_no_assumption_covers_an_indirect_form_of_execution(mode, form):
    """A trusted PATH, declared with a basis and met, changes nothing: in both modes the unit
    is not enough evidence, not conditionally safe."""
    unit = evidence(state=sp.CONDITIONAL, assumptions=(PATH,), execution_forms=(form,))
    decision = sp.decide(unit, mode=mode, declared=DECLARED)
    assert (decision.decision, decision.code) == (sp.KEPT, sp.FORM_NOT_COVERED)
    assert decision.state == sp.NOT_ENOUGH_EVIDENCE


MODEL = sp.TypedAssumption("library_model", "model", "st/cwe-78/all")
BINDINGS = sp.TypedAssumption("file_local_bindings", "evidence", "TABLE")


@pytest.mark.parametrize("mode", MODES)
def test_an_assumption_that_is_not_about_the_runtime_is_read_as_the_cell_declares(mode):
    unit = evidence(state=sp.CONDITIONAL, assumptions=(MODEL, BINDINGS))
    # Blocking, the default: conditionally safe like any other assumption.
    blocked = sp.decide(unit, mode=mode, declared=DECLARED)
    assert blocked.decision == sp.KEPT and blocked.state == sp.CONDITIONAL
    assert [a["blocking"] for a in blocked.assumptions] == [True, True]
    # Recorded: the rule's own conditions, shown with the decision, safe on evidence.
    recorded = sp.decide(unit, mode=mode, declared=DECLARED, analysis_assumptions=sp.RECORDED)
    assert (recorded.decision, recorded.code) == (sp.FILTERED, sp.RECORDED_CONDITIONS)
    # Never "safe on evidence": a decision that rests on a recorded condition is conditional.
    assert recorded.state == sp.CONDITIONAL
    assert sp.RECORDED_CONDITIONS not in sp.FILTERED_ON_EVIDENCE_CODES
    assert [(a["id"], a["blocking"]) for a in recorded.assumptions] == [
        ("library_model", False),
        ("file_local_bindings", False),
    ]
    assert recorded.record(steps={}, derivation="d")["analysis_assumptions"] == "recorded"


def test_the_recorded_reading_never_covers_a_runtime_assumption():
    unit = evidence(state=sp.CONDITIONAL, assumptions=(PATH, MODEL))
    cautious = sp.decide(unit, mode=sp.CAUTIOUS, analysis_assumptions=sp.RECORDED)
    assert (cautious.decision, cautious.code) == (sp.KEPT, sp.CONDITIONAL_KEPT)
    trusted = sp.decide(
        unit, mode=sp.TRUSTED_ENVIRONMENT, declared=DECLARED, analysis_assumptions=sp.RECORDED
    )
    assert (trusted.decision, trusted.code) == (sp.FILTERED, sp.CONDITIONAL_FILTERED)
    # Under the blocking reading the model assumption must be declared as well.
    blocked = sp.decide(unit, mode=sp.TRUSTED_ENVIRONMENT, declared=DECLARED)
    assert (blocked.decision, blocked.code) == (sp.KEPT, sp.NOT_DECLARED)
    with pytest.raises(ValueError, match="Unknown reading"):
        sp.decide(unit, mode=sp.CAUTIOUS, analysis_assumptions="ignored")


@pytest.mark.parametrize("mode", MODES)
def test_a_conditional_state_that_names_no_assumption_is_not_enough_evidence(mode):
    unit = evidence(state=sp.CONDITIONAL, assumptions=())
    decision = sp.decide(unit, mode=mode, declared=DECLARED)
    assert (decision.decision, decision.code) == (sp.KEPT, sp.INSUFFICIENT)


def test_every_code_has_one_state():
    assert sp.CONDITIONAL_CODES <= sp.KEPT_CODES | sp.FILTERED_CODES
    kept = sp.decide(evidence(rule_decision=sp.KEEP, rules=()), mode=sp.CAUTIOUS)
    assert kept.state is None
    assert sp.decide(evidence(), mode=sp.CAUTIOUS).state == sp.SAFE_ON_EVIDENCE
    closed = sp.decide(evidence(proof_stored=False), mode=sp.CAUTIOUS)
    assert closed.state == sp.NOT_ENOUGH_EVIDENCE


def test_a_safe_state_that_still_lists_assumptions_is_read_as_conditional():
    unit = evidence(state=sp.SAFE_ON_EVIDENCE, assumptions=(PATH,))
    assert sp.decide(unit, mode=sp.CAUTIOUS).code == sp.CONDITIONAL_KEPT


def test_a_partial_step_counts_only_when_the_units_file_is_known_to_be_analysed():
    partial = {"steps": {"bandit": "partial", "sink-locator": "completed"}}
    assert sp.decide(evidence(**partial), mode=sp.CAUTIOUS).code == sp.STEP_INCOMPLETE
    unknown = evidence(**partial, file_analysed=False)
    assert sp.decide(unknown, mode=sp.CAUTIOUS).code == sp.STEP_INCOMPLETE
    covered = evidence(**partial, file_analysed=True)
    assert sp.decide(covered, mode=sp.CAUTIOUS).code == sp.SAFE
    not_run = evidence(steps={"joern-confirm": "not_run"}, file_analysed=True)
    assert sp.decide(not_run, mode=sp.CAUTIOUS).code == sp.STEP_INCOMPLETE


def test_decide_both_gives_each_mode_and_an_unknown_mode_is_refused():
    both = sp.decide_both(evidence(**CONDITIONAL), declared=DECLARED)
    assert {mode: d.decision for mode, d in both.items()} == {
        sp.CAUTIOUS: sp.KEPT,
        sp.TRUSTED_ENVIRONMENT: sp.FILTERED,
    }
    with pytest.raises(ValueError, match="Unknown threat-model mode"):
        sp.decide(evidence(), mode="as-measured")


def test_every_code_is_either_a_kept_or_a_filtered_code():
    assert sp.KEPT_CODES.isdisjoint(sp.FILTERED_CODES)
    record = sp.decide(evidence(), mode=sp.CAUTIOUS).record(
        steps={"a": "completed"}, derivation="d"
    )
    assert record == {
        "version": "shared-safety-v1",
        "mode": "cautious",
        "rule_decision": "filter",
        "evidence_state": "safe_on_evidence",
        "state": "safe_on_evidence",
        "analysis_assumptions": "blocking",
        "decision": "filtered",
        "code": "safe_on_evidence",
        "assumptions": [],
        "gaps": [],
        "proofs": [],
        "steps": {"a": "completed"},
        "derivation": "d",
    }


def assessment(rule: str, proof: dict[str, Any] | None, disposition: str = "filtered") -> Any:
    return {
        "unit_id": "u1",
        "disposition": disposition,
        "adjudication": {
            "status": "filtered" if disposition == "filtered" else "kept",
            "rule": rule if disposition == "filtered" else None,
            "rules": [rule] if disposition == "filtered" else [],
            "evidence": [proof] if proof else [],
        },
    }


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    ("rule", "proof", "code"),
    [
        # A decision with no stored proof (rule G9 as stored today when the proof is absent).
        ("G9_CONSTANT_ORIGIN", None, sp.RULE_NOT_MODELLED),
        (
            "G8_CONSTANT_ARGV",
            {"rule": "G8_CONSTANT_ARGV", "id": "constant_argv_v1"},
            sp.RULE_NOT_MODELLED,
        ),
    ],
)
def test_the_stub_derivation_models_no_rule_so_nothing_stays_filtered(mode, rule, proof, code):
    derived = sp.derive_stub(assessment(rule, proof), steps={"semgrep-evidence": "completed"})
    assert derived.modelled is False and derived.state is None
    decision = sp.decide(derived, mode=mode, declared=DECLARED)
    assert (decision.decision, decision.code) == (sp.KEPT, code)


def test_the_stub_reads_only_what_is_plainly_stored():
    stored = sp.derive_stub(
        assessment("G8_CONSTANT_ARGV", {"rule": "G8_CONSTANT_ARGV", "id": "constant_argv_v1"})
    )
    assert stored.proof_stored is True and stored.command_recorded is None
    missing = sp.derive_stub(
        assessment("G8_CONSTANT_ARGV", {"rule": "G8_CONSTANT_ARGV", "id": "x"})
    )
    assert missing.proof_stored is False
    origin = sp.derive_stub(assessment("G9_CONSTANT_ORIGIN", None))
    assert origin.command_recorded is False and origin.proof_stored is False
    kept = sp.derive_stub(assessment("G8_CONSTANT_ARGV", None, disposition="review"))
    assert kept.rule_decision == sp.KEEP and kept.rules == ()
    single = {
        "unit_id": "u",
        "disposition": "filtered",
        "adjudication": {"status": "filtered", "rule": "G6_X"},
    }
    assert sp.filtering_rules(single) == ("G6_X",)


def view(**changes: Any) -> dict[str, Any]:
    base = {
        "modelled": True,
        "state": "conditional",
        "rules": ["G8_CONSTANT_ARGV"],
        "assumptions": [{"id": "program_search_path", "category": "runtime", "applies_to": "git"}],
        "gaps": [],
        "forms": ["program_search_path"],
        "validity_scope": {"not_recorded": ["cwd", "stdin", "input"]},
    }
    return {**base, **changes}


FILTERED_G8 = assessment("G8_CONSTANT_ARGV", {"rule": "G8_CONSTANT_ARGV", "id": "constant_argv_v1"})


@pytest.mark.parametrize("mode", MODES)
def test_a_view_that_does_not_say_the_program_is_in_the_table_is_not_enough_evidence(mode):
    """Gap (iii): an unknown program is never a direct PATH program by default."""
    derived = sp.evidence_from_view(FILTERED_G8, view(), steps={}, unrecorded_inputs=())
    assert derived.program_classified is False
    assert sp.decide(derived, mode=mode, declared=DECLARED).code == sp.PROGRAM_NOT_CLASSIFIED


@pytest.mark.parametrize("mode", MODES)
def test_a_command_proof_that_stores_no_command_is_not_enough_evidence(mode):
    """Gap (i): every decision of G9, and G4 and G5."""
    for rule in (
        "G9_CONSTANT_ORIGIN",
        "G4_JS_CONSTANT_COMMAND",
        "G5_JS_CONSTANT_OR_NUMERIC_COMMAND",
    ):
        derived = sp.evidence_from_view(
            assessment(rule, {"rule": rule}), view(rules=[rule], program_classified=True), steps={}
        )
        assert derived.command_recorded is False
        assert sp.decide(derived, mode=mode, declared=DECLARED).code == sp.COMMAND_NOT_RECORDED


@pytest.mark.parametrize("mode", MODES)
def test_no_condition_about_cwd_or_stdin_is_credited_when_the_record_lacks_them(mode):
    """Gap (ii): what the proof accepted without recording is credited only when the provider
    established it, whatever the form of the command."""
    full = view(program_classified=True)
    conditions = {"program_search_path": True}
    unread = sp.evidence_from_view(FILTERED_G8, full, steps={}, conditions=conditions)
    assert unread.unrecorded_inputs == ("cwd", "stdin", "input")
    assert sp.decide(unread, mode=mode, declared=DECLARED).code == sp.INPUTS_NOT_RECORDED
    partly = sp.evidence_from_view(
        FILTERED_G8, full, steps={}, conditions=conditions, unrecorded_inputs=("stdin",)
    )
    assert sp.decide(partly, mode=mode, declared=DECLARED).code == sp.INPUTS_NOT_RECORDED
    proof = {"id": "argv-inputs-v1", "inputs": {"cwd": "absent"}}
    read = sp.evidence_from_view(
        FILTERED_G8, full, steps={}, conditions=conditions, unrecorded_inputs=(), proofs=[proof]
    )
    decision = sp.decide(read, mode=mode, declared=DECLARED)
    assert decision.code != sp.INPUTS_NOT_RECORDED and decision.proofs == (proof,)
    assert decision.record(steps={}, derivation="d")["proofs"] == [proof]
    relative = sp.evidence_from_view(
        FILTERED_G8,
        view(program_classified=True, forms=["program_relative_path"]),
        steps={},
        conditions=conditions,
        unrecorded_inputs=(),
    )
    assert relative.execution_forms == (sp.RELATIVE_SCRIPT,)
    assert sp.decide(relative, mode=mode, declared=DECLARED).code == sp.FORM_NOT_COVERED


def test_a_complete_view_gives_the_conditional_decisions_of_each_mode():
    full = view(program_classified=True)
    without = sp.evidence_from_view(FILTERED_G8, full, steps={}, unrecorded_inputs=())
    assert without.unrecorded_inputs == () and without.assumptions[0].condition_met is None
    assert sp.decide(without, mode=sp.CAUTIOUS).code == sp.CONDITIONAL_KEPT
    assert sp.decide(without, mode=sp.TRUSTED_ENVIRONMENT, declared=DECLARED).code == (
        sp.CONDITION_NOT_MET
    )
    met = sp.evidence_from_view(
        FILTERED_G8,
        full,
        steps={},
        conditions={"program_search_path": True},
        unrecorded_inputs=(),
    )
    assert sp.decide(met, mode=sp.TRUSTED_ENVIRONMENT, declared=DECLARED).code == (
        sp.CONDITIONAL_FILTERED
    )
    # Start-up imports are an assumption; a module run by name is a form no assumption covers.
    interpreter = [{"id": "module_search_path"}, {"id": "interpreter_path"}]
    conditions = {"module_search_path": True, "interpreter_path": True}
    declared = {"module_search_path": "x", "interpreter_path": "x"}
    inline = sp.evidence_from_view(
        FILTERED_G8,
        view(program_classified=True, assumptions=interpreter, forms=["interpreter_inline_code"]),
        steps={},
        conditions=conditions,
        unrecorded_inputs=(),
    )
    assert sp.decide(inline, mode=sp.TRUSTED_ENVIRONMENT, declared=declared).code == (
        sp.CONDITIONAL_FILTERED
    )
    module = sp.evidence_from_view(
        FILTERED_G8,
        view(
            program_classified=True,
            assumptions=interpreter,
            state="not_enough_evidence",
            gaps=[{"id": "module_run_from_search_path"}],
        ),
        steps={},
        conditions=conditions,
        unrecorded_inputs=(),
    )
    assert module.execution_forms == (sp.INTERPRETER_RUNS_PROJECT_CODE,)
    assert sp.decide(module, mode=sp.TRUSTED_ENVIRONMENT, declared=declared).code == (
        sp.FORM_NOT_COVERED
    )
    # A decision that proves no command has no program to classify.
    flow = assessment("G1_CODEQL_SAFETY_EVIDENCE", {"rule": "G1_CODEQL_SAFETY_EVIDENCE"})
    model = [{"id": "library_model", "category": "model"}]
    refuted = sp.evidence_from_view(
        flow, view(rules=["G1_CODEQL_SAFETY_EVIDENCE"], assumptions=model, forms=[]), steps={}
    )
    assert refuted.program_classified is None and refuted.command_recorded is None
    gap = sp.evidence_from_view(
        FILTERED_G8,
        view(
            program_classified=True, state="not_enough_evidence", gaps=[{"id": "proof_not_stored"}]
        ),
        steps={},
    )
    assert gap.proof_stored is False
    unmodelled = sp.evidence_from_view(FILTERED_G8, view(modelled=False, state=None), steps={})
    assert sp.decide(unmodelled, mode=sp.CAUTIOUS).code == sp.RULE_NOT_MODELLED


def test_confirmed_sites_in_filtered_units_are_listed_and_nothing_else():
    units = [
        {
            "unit_id": "a",
            "location": {"path": "x.py", "start_line": 10, "end_line": 12},
            "final": {"disposition": "filtered"},
        },
        {
            "unit_id": "b",
            "location": {"path": "x.py", "start_line": 30, "end_line": 30},
            "final": {"disposition": "review"},
        },
        {"unit_id": "c", "location": {"path": "x.py", "start_line": None}, "final": {}},
    ]
    sites = [
        {"path": "x.py", "start_line": 11, "end_line": 11},
        {"path": "x.py", "start_line": 30},
        {"path": "y.py", "start_line": 10, "end_line": 12},
    ]
    assert sp.confirmed_site_violations(units, sites) == [
        {"path": "x.py", "start_line": 11, "end_line": 11, "unit_id": "a"}
    ]
