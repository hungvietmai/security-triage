"""The suite's expectations as data, for readers that do not import the suite.

Version 2 (`expectations.v2.json`, the review of 2026-12-01) is the current one. Version 1
(`expectations.json`) is frozen byte for byte; `changes_v2` pins its hash and lists every case
the review read. Regenerate version 2 after changing a case, from `backend/`:

    uv run python -m tests.counterexamples.expectations
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tests.counterexamples import cases_cwe78, cases_others
from tests.counterexamples.changes_v2 import (
    PRINCIPLES,
    REVIEW,
    V1_FILE,
    V1_SHA256,
    VERSION,
    change_list,
)
from tests.counterexamples.coverage import NOT_APPLICABLE, PRESENT_FAILURES
from tests.counterexamples.model import (
    ASSUMPTIONS,
    CLASSES,
    FOCUSES,
    GROUPS,
    MODES,
    Case,
)

DATA = Path(__file__).with_name("expectations.v2.json")
DATA_V1 = V1_FILE  # frozen: never regenerated
CASES: list[Case] = [*cases_cwe78.CASES, *cases_others.CASES]


def document() -> dict[str, Any]:
    """Every case's expected state and dispositions, the gaps, where present behaviour fails, and
    what changed since version 1."""
    cases = []
    for case in CASES:
        entry = case.expectation()
        failure = PRESENT_FAILURES.get(case.case_id)
        entry["present_behaviour_violates"] = (
            {
                "modes": list(failure[0]),
                "rule": failure[1].rule,
                "why": failure[1].why,
                "kind": failure[1].kind,
                "default_member": failure[1].default,
            }
            if failure is not None
            else None
        )
        cases.append(entry)
    return {
        "version": VERSION,
        "supersedes": {"version": 1, "file": V1_FILE.name, "sha256": V1_SHA256},
        "review": REVIEW,
        "suite": "counterexample development suite (agent J)",
        "warning": "development suite: never use or cite it as independent evidence",
        "modes": list(MODES),
        "classes": list(CLASSES),
        "focus_groups": list(FOCUSES),
        "weakness_groups": list(GROUPS),
        "states": ["safe-on-evidence", "conditionally-safe", "not-enough-evidence"],
        "assumptions": list(ASSUMPTIONS),
        "dispositions": {
            "review": "kept on the review list",
            "filtered": "filtered on evidence (by `control_rule` when one is named)",
            "review-or-filtered": "either; a positive control of a group without a filtering rule",
        },
        "rules_of_reading": [
            "not-enough-evidence: kept in both modes, recorded as not-enough-evidence",
            "conditionally-safe, cautious: kept and shown with every assumption in `requires`",
            "conditionally-safe, trusted-environment: filtered only when every assumption in "
            "`requires` is declared with a non-empty basis (`declared_in_trusted_mode`); otherwise "
            "kept and shown",
            "safe-on-evidence: filtered with no assumption when a `control_rule` is named",
            "`programs_as_classified`: how the expectation assumes a program classifier reads each "
            "program the case starts; a classifier that reads one differently must say so",
            "every second source of a rule (Semgrep evidence rules, Joern, Bandit's rating, the "
            "CodeQL evidence packs) is scripted output; the queries and rules are not run",
            "Outcome.detail of the present adapter carries the case's materials: profile, "
            "language, files, status, steps, findings, evidence_findings, units, assessments",
            "`changes_from_version_1`: every case the review read, `changed`, `added` or "
            "`unchanged`, with its old and new expectation, the reason and the basis (keys of "
            "`review_principles`)",
        ],
        "cases": cases,
        "not_applicable": [
            {"class": item.cls, "group": item.group, "kind": item.kind, "reason": item.reason}
            for item in NOT_APPLICABLE
        ],
        "review_principles": dict(PRINCIPLES),
        "changes_from_version_1": change_list({entry["case_id"]: entry for entry in cases}),
    }


def render() -> str:
    return json.dumps(document(), indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    DATA.write_bytes(render().encode("utf-8"))
