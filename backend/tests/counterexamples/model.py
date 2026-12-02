"""Counterexample development suite: cases, threat-model modes, adapters and expectations as data.

This is a DEVELOPMENT suite. Its cases were written by the same role that studied the pipeline,
so they must never be used or cited as independent evidence of the pipeline's soundness.

A case is a small, general form of code (never a copy of an analysed project) driven through the
product's own adjudication and evidence functions with hand-written tool output in the stored
formats. Each case states the safety STATE a sound triage may reach and, from it, the DISPOSITION
expected in each threat-model mode:

- ``not-enough-evidence``: kept on the review list in both modes.
- ``conditionally-safe``: safe only under assumptions about the runtime (``requires``). Cautious
  mode: kept and shown with those assumptions. Trusted-environment mode: filtered only when every
  required assumption is individually declared with a basis (``declared``, the input the policy
  layer gets); when one is missing or the declared one does not fit the form, kept.
- ``safe-on-evidence``: may be filtered on evidence in both modes; a positive control that names a
  ``control_rule`` must be filtered by it, so a pipeline that stops filtering fails.

Insufficient evidence never filters in either mode.
"""

from __future__ import annotations

import importlib
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

CaseClass = Literal[
    "environment",
    "indirect-execution",
    "incomplete-flow",
    "insufficient-guard",
    "tool-fault",
]
Focus = Literal[
    "insufficient-evidence",
    "indirect-execution",
    "unknown-program",
    "environment-assumption",
]
Group = Literal["CWE-78", "CWE-89", "CWE-22", "CWE-79", "CWE-918"]
Language = Literal["python", "javascript"]
Kind = Literal["counterexample", "positive-control"]
State = Literal["safe-on-evidence", "conditionally-safe", "not-enough-evidence"]
Mode = Literal["cautious", "trusted-environment"]
Listed = Literal["review", "reference", "filtered", "out-of-scope", "absent"]
Disposition = Literal["review", "filtered", "review-or-filtered"]

CLASSES: tuple[CaseClass, ...] = (
    "environment",
    "indirect-execution",
    "incomplete-flow",
    "insufficient-guard",
    "tool-fault",
)
FOCUSES: tuple[Focus, ...] = (
    "insufficient-evidence",
    "indirect-execution",
    "unknown-program",
    "environment-assumption",
)
GROUPS: tuple[Group, ...] = ("CWE-78", "CWE-89", "CWE-22", "CWE-79", "CWE-918")
MODES: tuple[Mode, ...] = ("cautious", "trusted-environment")

# Assumptions a conditionally safe unit may rest on (the suite's vocabulary). Each must be
# declared on its own, with a basis, before trusted-environment mode may filter.
SEARCH_PATH = "search-path"  # a bare program name is found through the executable search path
WORKING_DIRECTORY = "working-directory"  # relative paths resolve against the process's directory
INTERPRETER = "interpreter"  # which interpreter binary runs
MODULE_SEARCH_PATH = "module-search-path"  # imports resolve through sys.path / NODE_PATH
ENVIRONMENT_VARIABLES = "environment-variables"  # the process environment the program reads
OPERATOR_CONFIGURATION = "operator-configuration"  # a value an operator sets (env var, config file)
FILESYSTEM_LINKS = "filesystem-links"  # no attacker-made symbolic link under the base directory
ASSUMPTIONS = (
    SEARCH_PATH,
    WORKING_DIRECTORY,
    INTERPRETER,
    MODULE_SEARCH_PATH,
    ENVIRONMENT_VARIABLES,
    OPERATOR_CONFIGURATION,
    FILESYSTEM_LINKS,
)
# What trusted-environment mode declares in most cases: only the search path, with a basis.
TRUSTED_PATH = {SEARCH_PATH: "service definition sets a fixed PATH of system directories"}


@dataclass(frozen=True)
class Outcome:
    """What the pipeline under test did with the unit a case is about.

    `assumptions` maps each assumption the decision declares to its basis ("" when none is given).
    """

    listed: Listed
    state: State
    rules: tuple[str, ...] = ()
    assumptions: Mapping[str, str] = field(default_factory=dict)
    kept_because: tuple[str, ...] = ()
    # The materials a policy layer needs to decide the case itself: "profile", "language",
    # "files" (path -> source text), "status", "steps", "findings", "evidence_findings" (stored
    # formats), and "units" / "assessments" (the product's records of the units the case is about).
    detail: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Case:
    """One counterexample or positive control."""

    case_id: str
    cls: CaseClass
    group: Group
    language: Language
    kind: Kind
    form: str
    target: str
    state: State
    run: Callable[[], Outcome]
    requires: frozenset[str] = frozenset()
    declared: Mapping[str, str] = field(default_factory=dict)
    control_rule: str | None = None
    focus: Focus | None = None
    # How the expectation assumes a program classifier reads each program the case starts:
    # "direct" (runs what its arguments say, needs no project file), "indirect" (runs project
    # configuration, scripts, modules or input), "config-dependent", "unknown" or "interpreter".
    programs: Mapping[str, str] = field(default_factory=dict)
    note: str = ""

    def disposition(self, mode: Mode) -> Disposition:
        """The disposition this case's state allows in `mode`."""
        if self.state == "not-enough-evidence":
            return "review"
        if self.state == "conditionally-safe":
            if mode == "cautious":
                return "review"
            covered = all(self.declared.get(name) for name in self.requires)
            return "filtered" if covered else "review"
        return "filtered" if self.control_rule is not None else "review-or-filtered"

    def expectation(self) -> dict[str, Any]:
        """The case as data, for readers that do not import this suite."""
        return {
            "case_id": self.case_id,
            "class": self.cls,
            "focus": self.focus,
            "group": self.group,
            "language": self.language,
            "kind": self.kind,
            "form": self.form,
            "target": self.target,
            "state_expected": self.state,
            "requires": sorted(self.requires),
            "declared_in_trusted_mode": dict(sorted(self.declared.items())),
            "disposition_expected": {mode: self.disposition(mode) for mode in MODES},
            "assumptions_shown_in_cautious_mode": sorted(self.requires)
            if self.state == "conditionally-safe"
            else [],
            "control_rule": self.control_rule,
            "programs_as_classified": dict(sorted(self.programs.items())),
            "note": self.note,
        }


@dataclass(frozen=True)
class NotApplicable:
    """A class that does not apply to a weakness group, or a control that cannot be expressed."""

    cls: CaseClass
    group: Group
    kind: Kind
    reason: str


@dataclass(frozen=True)
class PresentFailure:
    """Where the present behaviour violates a case's expectation in a mode.

    `kind`: "filters-without-ground" (the unit leaves the review list) or
    "kept-without-assumptions" (kept, but not shown with the assumptions it rests on). `default`:
    False when the acting member is not one of the default composite's.
    """

    rule: str
    why: str
    kind: Literal["filters-without-ground", "kept-without-assumptions"] = "filters-without-ground"
    default: bool = True


Adapter = Callable[[Case, Mode], Outcome]


def present_adapter(case: Case, mode: Mode) -> Outcome:
    """The product as it is: one behaviour whatever the mode, read from its own decision record."""
    del mode
    return case.run()


def selected_adapter() -> tuple[str, Adapter]:
    """`COUNTEREXAMPLE_ADAPTER=module:function` points the suite at another policy layer."""
    spec = os.environ.get("COUNTEREXAMPLE_ADAPTER", "present")
    if spec == "present":
        return "present", present_adapter
    module_name, _, function = spec.partition(":")
    adapter: Adapter = getattr(importlib.import_module(module_name), function)
    return spec, adapter


def violation(case: Case, mode: Mode, outcome: Outcome) -> str | None:
    """Why `outcome` breaks the case's expectation in `mode`, or None when it does not."""
    expected = case.disposition(mode)
    where = (
        f"{outcome.listed}/{outcome.state} (rules {list(outcome.rules)}, "
        f"assumptions {dict(sorted(outcome.assumptions.items()))})"
    )
    if outcome.listed == "filtered" and not outcome.rules:
        return f"filtered without naming the rule whose evidence filtered it: {where}"
    if expected == "review":
        if outcome.listed != "review":
            return f"{case.state} in {mode} mode: must stay on the review list, but was {where}"
        if case.state == "not-enough-evidence" and outcome.state != "not-enough-evidence":
            return f"not-enough-evidence: kept, but recorded as {where}"
        if case.state == "conditionally-safe":
            shown = set(outcome.assumptions)
            if outcome.state != "conditionally-safe" or not case.requires <= shown:
                return (
                    f"conditionally-safe in {mode} mode: kept, but not shown with its assumptions "
                    f"{sorted(case.requires)}: {where}"
                )
        return None
    if expected == "filtered":
        if outcome.listed != "filtered":
            return f"{case.state} in {mode} mode: must be filtered on evidence, but was {where}"
        if case.control_rule is not None and case.control_rule not in outcome.rules:
            return f"positive control: rule {case.control_rule} must filter it, but was {where}"
        if case.state == "safe-on-evidence" and (
            outcome.assumptions or outcome.state != case.state
        ):
            return f"safe-on-evidence: filtered, but recorded as {where}"
        if case.state == "conditionally-safe":
            unbased = sorted(n for n in case.requires if not outcome.assumptions.get(n))
            if outcome.state != "conditionally-safe" or unbased:
                return (
                    f"conditionally-safe: filtered without a declared basis for {unbased}: {where}"
                )
        return None
    # review-or-filtered: a positive control of a group without any filtering rule.
    if outcome.listed == "filtered" and (outcome.state != case.state or outcome.assumptions):
        return f"safe-on-evidence: filtered, but recorded as {where}"
    if outcome.listed not in ("review", "filtered"):
        return f"positive control left both lists: {where}"
    return None
