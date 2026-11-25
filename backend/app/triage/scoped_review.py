"""A review scope applied after adjudication (command-injection-v0.9 and v0.10).

`review_scope.apply_review_scope` gives every unit in a file the scope leaves out the disposition
`out_of_scope`. That is the whole story for a detection family, which filters nothing. A family that
adjudicates also has units an evidence rule filtered, and for it the order matters:

- adjudication first, scope after. A unit an evidence rule filtered keeps its record and its
  disposition, wherever its file is: "filtered by evidence" then counts the same units with and
  without a scope, and stays comparable with the measurements made before the scope existed;
- only a unit still in the review list can leave it by scope. It keeps its priority, its alerts and
  its adjudication record (the reason ledger says what the evidence shows; the scope says nothing
  about that), and gains `review_scope`.

The scope is a statement about files, not evidence that an alert is false: such a unit is stored,
exported and counted apart, never as filtered. `review_scope.py` is pinned by the CWE-89 measurement
that introduced the scope; this module calls it and changes nothing in it. Stdlib only.
"""

from collections.abc import Mapping, Sequence
from typing import Any, Final

from app.triage.review_scope import apply_review_scope

VERSION: Final = "review-scope-after-adjudication-v1"
_REVIEW: Final = "review"


def scope_review_list(
    units: Sequence[Mapping[str, Any]],
    assessments: Sequence[Mapping[str, Any]],
    *,
    scope: str | None,
) -> list[dict[str, Any]]:
    """The assessments, with every unit still under review in a file outside `scope` moved out.

    Without a scope the assessments are returned unchanged. An unknown scope raises `ValueError`.
    """
    scoped = apply_review_scope(units, assessments, scope=scope)
    return [
        after if before.get("disposition") == _REVIEW else dict(before)
        for before, after in zip(assessments, scoped, strict=True)
    ]
