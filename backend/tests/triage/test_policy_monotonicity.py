"""Monotonicity of the shared safety policy: removing evidence never moves a unit from kept to
filtered. Same unit, same threat-model mode, same declared assumptions, every other condition
unchanged; only one piece of evidence is taken away.

The grid is every combination of the evidence a decision can rest on; each REMOVAL below takes
one piece away. The invariant is checked on the policy's decision function; how each rule and
each source reaches the policy with less evidence is the cell core's part
(tests/workflows/scans/test_cell_core.py: a switched-off source, a tool that did not run, a rule
whose evidence step is off, three-state file coverage).
"""

import dataclasses
import itertools
from collections.abc import Callable
from typing import Any

import pytest

from app.triage import safety_policy as sp

PATH = sp.TypedAssumption("program_search_path", "runtime", "id", condition_met=True)
MODEL = sp.TypedAssumption("library_model", "model", "pack")
DECLARED = {"program_search_path": "basis", "library_model": "basis"}

Removal = Callable[[sp.UnitEvidence], sp.UnitEvidence]


def _replace(**changes: Any) -> Removal:
    return lambda unit: dataclasses.replace(unit, **changes)


def _one_step(status: str) -> Removal:
    def remove(unit: sp.UnitEvidence) -> sp.UnitEvidence:
        first = next(iter(unit.steps))
        return dataclasses.replace(unit, steps={**unit.steps, first: status})

    return remove


def _condition_lost(unit: sp.UnitEvidence) -> sp.UnitEvidence:
    return dataclasses.replace(
        unit,
        assumptions=tuple(dataclasses.replace(a, condition_met=None) for a in unit.assumptions),
    )


# Each takes one piece of evidence away and leaves everything else as it was.
REMOVALS: dict[str, Removal] = {
    "the stored proof is missing": _replace(proof_stored=False),
    "the proof no longer holds the command": _replace(command_recorded=False),
    "an execution input is no longer established": _replace(unrecorded_inputs=("cwd",)),
    "the program is no longer in a table": _replace(program_classified=False),
    "a step failed": _one_step("failed"),
    "a step did not run": _one_step("not_run"),
    "a step is partial": _one_step("partial"),
    "file coverage becomes unknown": _replace(file_analysed=None),
    "file coverage becomes failed": _replace(file_analysed=False),
    "the rule is no longer modelled": _replace(modelled=False),
    "the state is no longer derived": _replace(state=None),
    "the state drops to not enough evidence": _replace(state=sp.NOT_ENOUGH_EVIDENCE),
    "a gap appears": _replace(gaps=("proof_not_readable",)),
    "a positive proof becomes an absence of flow": _replace(evidence_kind=sp.ABSENCE_OF_FLOW),
    "an assumption's condition is no longer verified": _condition_lost,
}


def grid() -> list[sp.UnitEvidence]:
    units = []
    for state, assumptions, steps, analysed, classified, recorded, forms in itertools.product(
        (sp.SAFE_ON_EVIDENCE, sp.CONDITIONAL, sp.NOT_ENOUGH_EVIDENCE),
        ((), (PATH,), (MODEL,), (PATH, MODEL)),
        ({"semgrep-evidence": "completed"}, {"semgrep-evidence": "partial"}),
        (True, None),
        (True, None),
        (True, None),
        ((), (sp.TASK_RUNNER,)),
    ):
        units.append(
            sp.UnitEvidence(
                unit_id="u",
                rule_decision=sp.FILTER,
                rules=("G8_CONSTANT_ARGV",),
                state=state,
                assumptions=assumptions,
                proof_stored=True,
                command_recorded=recorded,
                program_classified=classified,
                execution_forms=forms,
                steps=steps,
                file_analysed=analysed,
            )
        )
    return units


@pytest.mark.parametrize("name", sorted(REMOVALS))
@pytest.mark.parametrize("reading", sp.ANALYSIS_ASSUMPTIONS)
@pytest.mark.parametrize("mode", sp.MODES)
def test_removing_evidence_never_moves_a_unit_from_kept_to_filtered(mode, reading, name):
    filtered_before = 0
    for unit in grid():
        before = sp.decide(unit, mode=mode, declared=DECLARED, analysis_assumptions=reading)
        after = sp.decide(
            REMOVALS[name](unit), mode=mode, declared=DECLARED, analysis_assumptions=reading
        )
        filtered_before += before.decision == sp.FILTERED
        assert not (before.decision == sp.KEPT and after.decision == sp.FILTERED), (unit, name)
    # The grid is not vacuous: some units are filtered before the removal.
    assert filtered_before > 0


@pytest.mark.parametrize("reading", sp.ANALYSIS_ASSUMPTIONS)
def test_withdrawing_a_declared_assumption_never_filters_more(reading):
    for unit in grid():
        full = sp.decide(
            unit, mode=sp.TRUSTED_ENVIRONMENT, declared=DECLARED, analysis_assumptions=reading
        )
        for withdrawn in DECLARED:
            fewer = {key: value for key, value in DECLARED.items() if key != withdrawn}
            less = sp.decide(
                unit, mode=sp.TRUSTED_ENVIRONMENT, declared=fewer, analysis_assumptions=reading
            )
            assert not (full.decision == sp.KEPT and less.decision == sp.FILTERED)
        # The cautious mode never filters what the trusted-environment mode keeps.
        cautious = sp.decide(unit, mode=sp.CAUTIOUS, analysis_assumptions=reading)
        assert not (full.decision == sp.KEPT and cautious.decision == sp.FILTERED)
        # The blocking reading never filters what the recorded reading keeps.
        blocking = sp.decide(unit, mode=sp.TRUSTED_ENVIRONMENT, declared=DECLARED)
        recorded = sp.decide(
            unit, mode=sp.TRUSTED_ENVIRONMENT, declared=DECLARED, analysis_assumptions=sp.RECORDED
        )
        assert not (recorded.decision == sp.KEPT and blocking.decision == sp.FILTERED)


def test_the_policy_never_filters_a_unit_the_rules_kept_whatever_the_evidence():
    for unit in grid():
        kept = dataclasses.replace(unit, rule_decision=sp.KEEP, rules=())
        for mode in sp.MODES:
            assert sp.decide(kept, mode=mode, declared=DECLARED).decision == sp.KEPT
