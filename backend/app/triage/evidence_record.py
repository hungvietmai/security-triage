"""The stored evidence record of a decision (assumption-record-v1); no I/O.

A member whose Python config names `adjudication.assumption_record: "assumption-record-v1"`
runs `attach_records` on its assessments after adjudication. Every decision of the member then
carries `adjudication.evidence_record`: the rules, references to their evidence, the weakness each
rule assessed, typed assumptions and gaps, conditions the evidence checked, the validity scope and
the three-way state of `filter_assumptions` (safe on evidence, conditional, not enough evidence),
so the state is stored rather than only derived when read. Nothing else in the decision changes.

A step that changes a decision before this one may store the record itself (with `decided_by`
naming it); `attach_records` leaves a decision that already carries a record as it is. With the
key absent the step is not run, so every existing result keeps its bytes.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Final

from app.triage.adjudicate import FILTERED
from app.triage.filter_assumptions import FORMS_VERSION, VERSION, derive

RECORD_VERSION: Final = "assumption-record-v1"
# Values a config may name (app/scanners/profile.py keeps the same set; scanners may not import
# triage, tests/triage/test_evidence_record.py keeps the two in step).
ASSUMPTION_RECORDS: Final = frozenset({RECORD_VERSION})


def evidence_record(
    view: Mapping[str, Any],
    *,
    filtered: bool,
    decided_by: str | None = None,
    threat_model: str | None = None,
) -> dict[str, Any]:
    """The stored block for one decision, from a `filter_assumptions.derive` view."""
    return {
        "version": RECORD_VERSION,
        "derivation": VERSION,
        "forms_version": FORMS_VERSION,
        "threat_model": threat_model,
        "filtered": filtered,
        "decided_by": decided_by,
        "state": view["state"],
        "rules": view["rules"],
        "evidence": view["evidence"],
        "weakness_scope": view["weakness_scope"],
        "assumptions": view["assumptions"],
        "gaps": view["gaps"],
        "checked": view["checked"],
        "validity_scope": view["validity_scope"],
        "forms": view["forms"],
    }


def attach_records(
    assessments: Sequence[Mapping[str, Any]],
    *,
    record: str,
    family: str = "command-injection",
) -> list[dict[str, Any]]:
    """The assessments, each decision with its evidence record; the input is not changed."""
    if record not in ASSUMPTION_RECORDS:
        raise ValueError(f"Unknown assumption record: {record!r}")
    out: list[dict[str, Any]] = []
    for assessment in assessments:
        result = dict(assessment)
        adjudication = assessment.get("adjudication")
        if isinstance(adjudication, Mapping) and "evidence_record" not in adjudication:
            disposition = str(assessment.get("disposition"))
            view = derive(adjudication, disposition=disposition, family=family)
            result["adjudication"] = {
                **adjudication,
                "evidence_record": evidence_record(view, filtered=disposition == FILTERED),
            }
        out.append(result)
    return out
