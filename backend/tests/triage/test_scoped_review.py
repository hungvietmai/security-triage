"""A review scope applied after adjudication: only a unit still under review can leave the list."""

import pytest

from app.triage.review_scope import OUT_OF_SCOPE, SCOPE_CONDITION, SCOPE_DECISION
from app.triage.scoped_review import scope_review_list

SCOPE = "review-scope-v1"
UNITS = [
    {"unit_id": "kept-code", "path": "pkg/run.py"},
    {"unit_id": "kept-test", "path": "tests/test_run.py"},
    {"unit_id": "filtered-test", "path": "tests/test_run.py"},
    {"unit_id": "filtered-code", "path": "pkg/run.py"},
]


def _assessment(unit_id: str, disposition: str) -> dict[str, object]:
    return {
        "unit_id": unit_id,
        "priority": "P3",
        "disposition": disposition,
        "decision_id": "D9_SINGLE_TOOL" if disposition == "review" else "F8_CONSTANT_ARGV",
        "matched_conditions": ["single_tool"],
        "reason": "as adjudicated",
        "adjudication": {"version": "adjudicate-v0.7-per-reason", "reasons": [{"status": "open"}]},
    }


ASSESSMENTS = [
    _assessment("kept-code", "review"),
    _assessment("kept-test", "review"),
    _assessment("filtered-test", "filtered"),
    _assessment("filtered-code", "filtered"),
]


def test_only_a_unit_under_review_in_test_code_moves():
    scoped = {a["unit_id"]: a for a in scope_review_list(UNITS, ASSESSMENTS, scope=SCOPE)}
    assert [a["disposition"] for a in scoped.values()] == [
        "review",
        OUT_OF_SCOPE,
        "filtered",
        "filtered",
    ]
    moved = scoped["kept-test"]
    assert moved["decision_id"] == SCOPE_DECISION
    assert moved["matched_conditions"] == ["single_tool", SCOPE_CONDITION]
    assert moved["review_scope"]["scope"] == SCOPE and "tests/test_run.py" in moved["reason"]
    # What the evidence showed stays: the priority and the adjudication record.
    assert (moved["priority"], moved["adjudication"]) == ("P3", ASSESSMENTS[1]["adjudication"])


def test_a_unit_filtered_by_evidence_keeps_its_record_in_any_file():
    scoped = scope_review_list(UNITS, ASSESSMENTS, scope=SCOPE)
    assert scoped[2] == ASSESSMENTS[2] and scoped[3] == ASSESSMENTS[3]
    assert scoped[0] == ASSESSMENTS[0]
    assert "review_scope" not in scoped[2]


def test_the_input_is_never_changed_and_no_scope_changes_nothing():
    before = [dict(a) for a in ASSESSMENTS]
    scoped = scope_review_list(UNITS, ASSESSMENTS, scope=SCOPE)
    assert ASSESSMENTS == before and scoped is not ASSESSMENTS
    assert scope_review_list(UNITS, ASSESSMENTS, scope=None) == ASSESSMENTS


def test_an_unknown_scope_is_refused():
    with pytest.raises(ValueError, match="Unknown review scope"):
        scope_review_list(UNITS, ASSESSMENTS, scope="review-scope-v9")
