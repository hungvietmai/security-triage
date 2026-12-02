"""The suite's own data: published expectations in sync, coverage complete, vocabulary closed, and
the findings table bound to what the present product does."""

from __future__ import annotations

import hashlib
import json

import pytest

from tests.counterexamples.changes_v2 import (
    CHANGES,
    PRINCIPLES,
    V1_SHA256,
    VERSION,
    expectation_of,
    version_1_cases,
)
from tests.counterexamples.coverage import NOT_APPLICABLE, PRESENT_FAILURES
from tests.counterexamples.expectations import CASES, DATA, DATA_V1, document
from tests.counterexamples.model import ASSUMPTIONS, CLASSES, FOCUSES, GROUPS, MODES

BY_ID = {case.case_id: case for case in CASES}


def test_published_expectations_match_the_cases() -> None:
    published = json.loads(DATA.read_text(encoding="utf-8"))
    assert published["version"] == VERSION
    assert published == json.loads(json.dumps(document())), (
        f"{DATA.name} is stale: run `uv run python -m tests.counterexamples.expectations`"
    )


def test_version_1_is_kept_byte_identical() -> None:
    assert DATA_V1 != DATA
    assert hashlib.sha256(DATA_V1.read_bytes()).hexdigest() == V1_SHA256


def test_change_list_accounts_for_every_difference_from_version_1() -> None:
    """No expectation changes silently: a case whose expectation differs from version 1 is listed
    as changed, a new case as added, and a case listed as unchanged really is."""
    old = version_1_cases()
    new = {case.case_id: case.expectation() for case in CASES}
    listed = {change.case_id: change for change in CHANGES}
    assert len(listed) == len(CHANGES), "a case is listed twice"
    assert set(old) <= set(new), "a version 1 case was removed"
    assert set(listed) <= set(new)
    for case_id, entry in new.items():
        if case_id not in old:
            assert listed[case_id].change == "added", case_id
        elif expectation_of(old[case_id]) != expectation_of(entry):
            assert listed[case_id].change == "changed", case_id
        elif case_id in listed:
            assert listed[case_id].change == "unchanged", case_id
    for change in CHANGES:
        assert change.reason and change.basis, change.case_id
        assert set(change.basis) <= set(PRINCIPLES), change.case_id


def test_case_ids_are_unique_and_failures_name_existing_cases() -> None:
    ids = [case.case_id for case in CASES]
    assert len(ids) == len(set(ids))
    assert set(PRESENT_FAILURES) <= set(ids)
    assert all(set(modes) <= set(MODES) for modes, _ in PRESENT_FAILURES.values())


def test_every_class_and_group_has_a_counterexample_and_a_control_or_a_reason() -> None:
    present = {(case.cls, case.group, case.kind) for case in CASES}
    explained = {(item.cls, item.group, item.kind) for item in NOT_APPLICABLE}
    assert not present & explained, "a reason is given where cases exist"
    missing = [
        (cls, group, kind)
        for cls in CLASSES
        for group in GROUPS
        for kind in ("counterexample", "positive-control")
        if (cls, group, kind) not in present | explained
    ]
    assert missing == []


def test_every_focus_group_has_a_counterexample_and_a_positive_control() -> None:
    for focus in FOCUSES:
        kinds = {case.kind for case in CASES if case.focus == focus}
        assert kinds == {"counterexample", "positive-control"}, focus


def test_assumptions_use_the_suite_vocabulary() -> None:
    for case in CASES:
        assert case.requires <= set(ASSUMPTIONS), case.case_id
        assert set(case.declared) <= set(ASSUMPTIONS), case.case_id
        assert (case.state == "conditionally-safe") == bool(case.requires), case.case_id
        assert (case.control_rule is not None) <= (case.kind == "positive-control"), case.case_id


@pytest.mark.parametrize("case_id", sorted(PRESENT_FAILURES))
def test_findings_table_names_what_the_present_product_does(case_id: str) -> None:
    """Each row of the findings table is checked against the product, not copied from a probe."""
    _, failure = PRESENT_FAILURES[case_id]
    outcome = BY_ID[case_id].run()
    if failure.kind == "kept-without-assumptions":
        assert outcome.listed == "review" and not outcome.assumptions
    else:
        assert outcome.listed == "filtered"
        assert failure.rule in outcome.rules
