"""Counterexamples and positive controls against the pipeline under test, in both threat modes.

DEVELOPMENT suite: never use or cite it as independent evidence. With the present product (the
default adapter) a case listed in `coverage.PRESENT_FAILURES` is a strict expected failure: it
documents where the product filters, demotes or declares safe without sufficient ground. Point the
suite at another policy layer with `COUNTEREXAMPLE_ADAPTER=module:function`; the expected failures
then do not apply.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from tests.counterexamples.coverage import PRESENT_FAILURES
from tests.counterexamples.expectations import CASES
from tests.counterexamples.model import MODES, Case, Mode, selected_adapter, violation

ADAPTER_NAME, ADAPTER = selected_adapter()


def _params() -> Iterator[Any]:
    for case in CASES:
        for mode in MODES:
            marks = []
            failure = PRESENT_FAILURES.get(case.case_id)
            if ADAPTER_NAME == "present" and failure is not None and mode in failure[0]:
                reason = f"present behaviour, {failure[1].rule}: {failure[1].why}"
                # Only a broken expectation counts: a harness error still fails the suite.
                marks.append(pytest.mark.xfail(strict=True, raises=AssertionError, reason=reason))
            yield pytest.param(case, mode, marks=marks, id=f"{case.case_id}-{mode}")


@pytest.mark.parametrize(("case", "mode"), list(_params()))
def test_case_meets_its_expectation(case: Case, mode: Mode) -> None:
    outcome = ADAPTER(case, mode)
    problem = violation(case, mode, outcome)
    assert problem is None, f"{case.case_id} [{mode}]: {problem}"
