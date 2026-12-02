"""Adapter that points the counterexample suite at the PLAIN-PROFILE path (candidate int2, M4).

    COUNTEREXAMPLE_ADAPTER=tests.counterexample_policy_step_adapter:policy_step \
        pytest tests/counterexamples

The case's unit is disposed of by `policy_step.PolicyStep.after_adjudication` (cautious mode, the
only mode a profile can name), not by the cell layer. It reads the same materials as
`counterexample_policy_adapter` (`outcome.detail`) and shares its translation tables. Adapted from
the instrument of the independent acceptance (ACCEPTANCE-F-2026-12-02,
scripts/adapter/acc_adapter.py).
Cautious mode only: a trusted-environment case does not apply to the product path.
"""

from __future__ import annotations

import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

from app.scanners.pipeline import PipelineResult
from app.scanners.profile import SafetyPolicySpec, load_member_profile
from app.triage import safety_policy as sp
from app.workflows.scans.families import FAMILY_OF_PROFILE
from app.workflows.scans.policy_step import RECORD_KEY, PolicyStep
from app.workflows.scans.results import LanguageResult
from tests.counterexample_policy_adapter import _STATES, _shown  # translation tables
from tests.counterexamples.model import Case, Mode, Outcome

ROOT = Path(__file__).resolve().parents[2]


def policy_step(case: Case, mode: Mode) -> Outcome:
    assert mode == "cautious", "the product path has the cautious mode only"
    present = case.run()
    detail = present.detail
    chosen = [dict(item) for item in detail.get("assessments") or []]
    if not chosen or not detail.get("profile"):
        return present
    profile_id, language = str(detail["profile"]), str(detail["language"])
    family = FAMILY_OF_PROFILE[profile_id]
    member = load_member_profile(ROOT, f"profiles/{profile_id}/profile.json")
    steps = {
        n: (dict(s) if isinstance(s, Mapping) else {"status": str(s)})
        for n, s in (detail.get("steps") or {}).items()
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
    step = PolicyStep(
        SafetyPolicySpec(version="shared-safety-v1", mode="cautious"),
        members={family: member},
        language=language,
        source=None,
        read_text=files.get,
        read_all=lambda: files,
    )
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for name, text in (detail.get("partial_logs") or {}).items():
            (folder / f"{name}.sarif").write_text(str(text), encoding="utf-8")
        decided = step.after_adjudication(family, result, folder)
    decisions = [item[RECORD_KEY] for item in decided.assessments if item.get(RECORD_KEY)]
    if not decisions:
        return present
    rules = tuple(
        dict.fromkeys(
            str(r)
            for item in decided.assessments
            for r in (item.get("adjudication") or {}).get("rules") or []
        )
    )
    states = {str(r.get("state")) for r in decisions}
    conditional = sp.CONDITIONAL in states
    shown: dict[str, str] = {}
    for record in decisions:
        if record.get("state") == sp.CONDITIONAL:
            shown.update(_shown(record))
    new_detail = {**detail, "assessments": decided.assessments, "policy_decisions": decisions}
    if all(item.get("disposition") == "filtered" for item in decided.assessments):
        state = "conditionally-safe" if conditional else _STATES[sp.SAFE_ON_EVIDENCE]
        return Outcome("filtered", state, rules, shown, present.kept_because, new_detail)
    codes = tuple(str(r.get("code")) for r in decisions if r.get("decision") == "kept")
    kept_states = {str(r.get("state")) for r in decisions if r.get("decision") == "kept"}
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
