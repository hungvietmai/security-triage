"""Adapter that points the counterexample suite (tests/counterexamples, agent J's, unchanged) at
the shared safety policy of a NEW cell configuration.

    COUNTEREXAMPLE_ADAPTER=tests.counterexample_policy_adapter:policy pytest tests/counterexamples

For a case, the product's own run gives the units and the member's decisions (`case.run()`). The
adapter then does what a cell with `shared-safety-v1` does: it builds the cell of the case's
member in the suite's mode (cautious, or trusted-environment declaring exactly the assumptions
the case declares), runs `cell_core.apply_cell_decisions` with the cell's own evidence provider
and the case's source text, and reports the outcome in the suite's vocabulary. Nothing of the
suite is edited.

`COUNTEREXAMPLE_ANALYSIS_ASSUMPTIONS` chooses how the cell reads assumptions that are not about
the runtime: `recorded` (the default here: the suite's "safe on evidence" for the controls of
rules G1 and G10 presupposes it) or `blocking` (the default of a cell).

What the adapter cannot take from the suite's materials: the status of the call locator (it is
read as completed).
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Mapping
from functools import cache
from pathlib import Path
from typing import Any, cast

from app.scanners import cells
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import load_member_profile
from app.triage import safety_policy as sp
from app.workflows.scans import cell_core
from app.workflows.scans.families import FAMILIES, FAMILY_OF_PROFILE
from app.workflows.scans.results import LanguageResult
from tests.counterexamples.model import Case, Mode, Outcome, State

ROOT = Path(__file__).resolve().parents[2]
READING_VARIABLE = "COUNTEREXAMPLE_ANALYSIS_ASSUMPTIONS"
# The suite's assumption names -> the typed assumptions of the evidence providers.
TYPED: Mapping[str, tuple[str, ...]] = {
    "search-path": ("program_search_path",),
    "interpreter": ("interpreter_path",),
    "module-search-path": ("module_search_path",),
    "environment-variables": ("environment_trusted", "shell_runtime"),
    "operator-configuration": ("environment_trusted",),
    "working-directory": ("working_directory_trusted",),
    "filesystem-links": ("filesystem_links_trusted",),
}
_STATES: Mapping[str, State] = {
    sp.SAFE_ON_EVIDENCE: "safe-on-evidence",
    sp.CONDITIONAL: "conditionally-safe",
    sp.NOT_ENOUGH_EVIDENCE: "not-enough-evidence",
}


def reading() -> str:
    return os.environ.get(READING_VARIABLE, sp.BLOCKING)


@cache
def _base_cell(profile_id: str, language: str) -> cells.CellConfig:
    member = load_member_profile(ROOT, f"profiles/{profile_id}/profile.json")
    family = FAMILY_OF_PROFILE[profile_id]
    return cells.cell_from_member(
        member,
        language,
        cell_id=f"{profile_id}:{language}",
        family=family,
        cwe=FAMILIES[family].cwe,
    )


def _cell(case: Case, mode: Mode, profile_id: str, language: str) -> cells.CellConfig:
    threat: dict[str, Any] = {"mode": mode, "analysis_assumptions": reading()}
    if mode == "trusted-environment":
        declared = [
            {"id": typed, "basis": basis}
            for name, basis in sorted(case.declared.items())
            for typed in TYPED.get(name, (name,))
        ]
        if not declared:
            # The mode must declare something to exist; an assumption no case needs.
            declared = [{"id": "none_declared_by_the_case", "basis": "placeholder of the adapter"}]
        threat["assumptions"] = declared
    return cells.reconfigure(
        _base_cell(profile_id, language),
        cell_id=f"{case.case_id}:{mode}",
        threat_model=threat,
        safety_policy="shared-safety-v1",
    )


def _shown(policy: Mapping[str, Any]) -> dict[str, str]:
    """The assumptions a decision rests on, in the suite's names, each with its declared basis.

    An assumption the cell only records (one of the rule's own conditions) is not one the unit's
    disposition rests on in this threat model; it stays in the decision record.
    """
    shown: dict[str, str] = {}
    for item in policy.get("assumptions") or []:
        if not item.get("blocking", True):
            continue
        for name, typed in TYPED.items():
            if item.get("id") in typed:
                shown[name] = str(item.get("basis") or "")
    return shown


def policy(case: Case, mode: Mode) -> Outcome:
    """The case's unit as a cell with the shared safety policy in `mode` disposes of it."""
    present = case.run()
    detail = present.detail
    chosen = [dict(item) for item in detail.get("assessments") or []]
    if not chosen or not detail.get("profile"):
        return present
    profile_id, language = str(detail["profile"]), str(detail["language"])
    steps = {
        name: (dict(step) if isinstance(step, Mapping) else {"status": str(step)})
        for name, step in (detail.get("steps") or {}).items()
    }
    steps.setdefault("sink-locator", {"status": "completed"})
    result = LanguageResult(
        language,
        PipelineResult(
            status=cast(Any, detail.get("status") or "completed"),
            steps=cast(Any, steps),
            findings=cast(Any, list(detail.get("findings") or [])),
            codeql_query_files=None,
            codeql_pack_manifest=None,
        ),
        {},
        cast(Any, list(detail.get("units") or [])),
        chosen,
    )
    files: Mapping[str, str] = detail.get("files") or {}
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for name, text in (detail.get("partial_logs") or {}).items():
            (folder / f"{name}.sarif").write_text(str(text), encoding="utf-8")
        decided = cell_core.apply_cell_decisions(
            result,
            _cell(case, mode, profile_id, language),
            folder=folder,
            read_text=files.get,
            read_all=lambda: files,
        )
    decisions = [item["cell_policy"] for item in decided.assessments if item.get("cell_policy")]
    if not decisions:
        # The rules filtered nothing and the provider shows nothing: the product's own outcome.
        return present
    rules = tuple(
        dict.fromkeys(
            str(rule)
            for item in decided.assessments
            for rule in (item.get("adjudication") or {}).get("rules") or []
        )
    )
    states = {str(record.get("state")) for record in decisions}
    conditional = sp.CONDITIONAL in states
    shown: dict[str, str] = {}
    for record in decisions:
        if record.get("state") == sp.CONDITIONAL:
            shown.update(_shown(record))
    new_detail = {**detail, "assessments": decided.assessments, "cell_policy": decisions}
    if all(item.get("disposition") == "filtered" for item in decided.assessments):
        state = "conditionally-safe" if conditional else _STATES[sp.SAFE_ON_EVIDENCE]
        return Outcome("filtered", state, rules, shown, present.kept_because, new_detail)
    codes = tuple(
        str(record.get("code")) for record in decisions if record.get("decision") == "kept"
    )
    kept_states = {str(r.get("state")) for r in decisions if r.get("decision") == "kept"}
    # A unit one of whose decisions lacks evidence is not enough evidence as a whole.
    state = (
        "conditionally-safe" if kept_states == {sp.CONDITIONAL} else _STATES[sp.NOT_ENOUGH_EVIDENCE]
    )
    return Outcome(
        "review",
        state,
        (),
        shown if state == "conditionally-safe" else {},
        (*present.kept_because, *codes),
        new_detail,
    )
