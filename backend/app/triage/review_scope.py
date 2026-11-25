"""The review scope of a detection family: which files' units stay out of the review list.

A member's language config may name a scope (`"review_scope": "review-scope-v1"`). After the merge,
every unit lies in one file; a unit whose file the scope leaves out gets the disposition
`out_of_scope`: it stays stored with its alerts, traceable to the original SARIF results and listed
by file in the report, but it is neither in the review list nor counted as filtered by evidence.
Unit identities do not change. Stdlib only.

`review-scope-v1` (artifacts/cwe89-deep-eval/SCOPE-RULE.md, frozen 2026-11-20T14:11:33Z) leaves out
test code: a `test`, `tests` or `testing` folder, `test_*.py`, `*_test.py` and `conftest.py`.
"""

import re
from collections.abc import Mapping, Sequence
from typing import Any, Final

OUT_OF_SCOPE: Final = "out_of_scope"
SCOPE_DECISION: Final = "S1_OUTSIDE_REVIEW_SCOPE"
SCOPE_CONDITION: Final = "outside_review_scope"

REVIEW_SCOPES: Final[Mapping[str, re.Pattern[str]]] = {
    "review-scope-v1": re.compile(
        r"(^|/)(tests?|testing)(/|$)|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$"
    ),
}
# What each scope leaves out, in the words of the report.
SCOPE_LABELS: Final[Mapping[str, str]] = {"review-scope-v1": "mã kiểm thử"}


def outside(path: str | None, scope: str) -> bool:
    """Whether `path` (relative to the source root) lies outside the review scope `scope`."""
    if path is None:
        return False
    normalised = path.replace("\\", "/").removeprefix("./").lstrip("/")
    return bool(REVIEW_SCOPES[scope].search(normalised))


def apply_review_scope(
    units: Sequence[Mapping[str, Any]],
    assessments: Sequence[Mapping[str, Any]],
    *,
    scope: str | None,
) -> list[dict[str, Any]]:
    """The assessments, with every unit in a file outside `scope` moved out of the review list.

    Only the disposition, decision, conditions and reason of such a unit change, and the assessment
    (which is also its stored evidence record) gains `review_scope`; priority and the adjudication
    record stay, since the scope says nothing about what the evidence shows. Without a scope the
    assessments are returned unchanged.
    """
    if scope is None:
        return [dict(assessment) for assessment in assessments]
    if scope not in REVIEW_SCOPES:
        raise ValueError(f"Unknown review scope: {scope!r}")
    path_of = {unit["unit_id"]: unit["path"] for unit in units}
    out: list[dict[str, Any]] = []
    for assessment in assessments:
        path = path_of.get(assessment["unit_id"])
        if not outside(path, scope):
            out.append(dict(assessment))
            continue
        out.append(
            {
                **assessment,
                "disposition": OUT_OF_SCOPE,
                "decision_id": SCOPE_DECISION,
                "matched_conditions": [*assessment.get("matched_conditions", []), SCOPE_CONDITION],
                "reason": reason(scope, path),
                "review_scope": {
                    "scope": scope,
                    "outside": True,
                    "label": SCOPE_LABELS[scope],
                    "pattern": REVIEW_SCOPES[scope].pattern,
                },
            }
        )
    return out


def reason(scope: str, path: str | None) -> str:
    return (
        f"Ngoài phạm vi rà ({scope}): {path} là {SCOPE_LABELS[scope]}. Cảnh báo vẫn được lưu "
        "và truy được về SARIF gốc; mục không vào danh sách rà và không phải là đã gạn theo bằng "
        "chứng."
    )
