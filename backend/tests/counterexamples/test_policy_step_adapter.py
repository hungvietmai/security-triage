"""The counterexample suite through the plain-profile path (candidate int2, M4).

The frozen adapter goes through the cell layer, which the scan path does not use. This one goes
through `PolicyStep`. What must hold on the product path: no case that must be kept is filtered
(the cautious policy only keeps more than the member's rule did). Positive controls the cautious
policy keeps although the suite expects a filter are conservative and are counted, not failed.
"""

from tests.counterexample_policy_step_adapter import policy_step
from tests.counterexamples.expectations import CASES
from tests.counterexamples.model import violation


def test_the_policy_step_never_filters_a_case_that_must_be_kept():
    unsafe: list[str] = []
    errors: list[str] = []
    for case in CASES:
        try:
            outcome = policy_step(case, "cautious")
        except Exception as exc:  # a harness error is reported, never hidden
            errors.append(f"{case.case_id}: {type(exc).__name__}: {exc}")
            continue
        if outcome.listed == "filtered" and violation(case, "cautious", outcome) is not None:
            unsafe.append(case.case_id)
    assert errors == []
    assert unsafe == []
