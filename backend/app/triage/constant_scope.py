"""Opt-in rescoping of the constant-command rules G2 and G8 (constant-scope-v1); no I/O.

A member whose Python config names `adjudication.constant_scope: "exec-forms-v1"` (first:
command-injection-py-v0.4) runs `rescope` on its assessments right after `adjudicate`. A candidate
that G2 or G8 filtered keeps its filter only when its stored proof says what runs:

- **not enough evidence** (`filter_assumptions`: a gap, such as a task runner reading project
  configuration, a script or program found through the working directory, a program read from
  standard input; see `exec_forms`): the candidate is no longer filtered. It is kept with
  `constant_command_target_not_in_evidence`; the reasons G2 or G8 had refuted are open again with
  that code; the proof is kept under `examined.constant_scope`;
- **conditional** (assumptions only: PATH, the interpreter, a package source, ...) and **safe on
  evidence**: filtered as before.

Nothing else changes, and nothing is ever filtered here: every other decision, every unit that was
not filtered and every rule other than G2 and G8 (G9 records no command) is returned as it came.

When the member also stores evidence records (`assumption_record`, `evidence_record.py`), a
decision this step changes gets its record here, with the state of the proof that no longer filters
and `decided_by: constant-scope-v1`; `attach_records` then leaves it as it is.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Final

from app.triage.adjudicate import CONSTANT_ARGV, FILTERED, LITERAL_COMMAND, REVIEW
from app.triage.evidence_record import ASSUMPTION_RECORDS, evidence_record
from app.triage.filter_assumptions import FORMS_VERSION, NOT_ENOUGH_EVIDENCE, derive

SCOPE_VERSION: Final = "constant-scope-v1"
# Values a config may name (app/scanners/profile.py keeps the same set; scanners may not import
# triage, tests/workflows/scans/test_cwe78_py_v04.py keeps the two in step).
CONSTANT_SCOPES: Final = frozenset({"exec-forms-v1"})
# The kept reason this step records.
TARGET_NOT_IN_EVIDENCE: Final = "constant_command_target_not_in_evidence"
CONSTANT_RULES: Final = frozenset({LITERAL_COMMAND, CONSTANT_ARGV})

_REASON: Final = (
    "Giữ lại (constant-scope-v1): lệnh của lời gọi này là hằng, nhưng nó chuyển quyền chạy cho "
    "một đích mà bằng chứng không chứa ({items}). Lệnh hằng không đủ để kết luận thứ được chạy "
    "là an toàn; điều này không có nghĩa là có lỗi. Chứng minh cũ được giữ trong bản ghi."
)


def _keep(assessment: Mapping[str, Any], view: Mapping[str, Any]) -> dict[str, Any]:
    old = assessment["adjudication"]
    words = ", ".join(dict.fromkeys(f"{gap['id']}: {gap['applies_to']}" for gap in view["gaps"]))
    record: dict[str, Any] = {
        key: value for key, value in old.items() if key not in {"assumptions", "partial_run"}
    }
    record.update(
        status="kept",
        rule=None,
        rules=[],
        kept_because=[TARGET_NOT_IN_EVIDENCE],
        evidence=[],
        reason=_REASON.format(items=words),
        examined={
            **(old.get("examined") or {}),
            "constant_scope": {
                "version": SCOPE_VERSION,
                "forms_version": FORMS_VERSION,
                "state": view["state"],
                "rules": list(old.get("rules") or []),
                "assumptions": view["assumptions"],
                "gaps": view["gaps"],
                "evidence": old.get("evidence") or [],
                "assumptions_marker": old.get("assumptions"),
            },
        },
    )
    if isinstance(old.get("reasons"), list):
        record["reasons"] = [
            {**reason, "status": "open", "refuted_by": None, "kept_because": TARGET_NOT_IN_EVIDENCE}
            if reason.get("refuted_by") in CONSTANT_RULES
            else dict(reason)
            for reason in old["reasons"]
        ]
    return {**assessment, "disposition": REVIEW, "adjudication": record}


def rescope(
    assessments: Sequence[Mapping[str, Any]],
    *,
    scope: str,
    record: str | None = None,
    family: str = "command-injection",
) -> list[dict[str, Any]]:
    """The assessments after the opt-in step of the module docstring; the input is not changed."""
    if scope not in CONSTANT_SCOPES:
        raise ValueError(f"Unknown constant scope: {scope!r}")
    if record is not None and record not in ASSUMPTION_RECORDS:
        raise ValueError(f"Unknown assumption record: {record!r}")
    out: list[dict[str, Any]] = []
    for assessment in assessments:
        adjudication = assessment.get("adjudication")
        constant = (
            isinstance(adjudication, Mapping)
            and assessment.get("disposition") == FILTERED
            and bool(set(adjudication.get("rules") or []) & CONSTANT_RULES)
        )
        if not constant:
            out.append(dict(assessment))
            continue
        view = derive(adjudication, disposition=FILTERED, family=family)
        if view["state"] != NOT_ENOUGH_EVIDENCE:
            out.append(dict(assessment))
            continue
        kept = _keep(assessment, view)
        if record is not None:
            stored = evidence_record(view, filtered=False, decided_by=SCOPE_VERSION)
            kept["adjudication"] = {**kept["adjudication"], "evidence_record": stored}
        out.append(kept)
    return out
