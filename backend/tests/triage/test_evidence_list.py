"""The evidence-backed review list (`app.triage.evidence_list`): which units it marks and how."""

import pytest

from app.scanners.profile import REVIEW_LISTS
from app.triage.evidence_list import (
    EVIDENCE_LISTS,
    REFERENCE_LIST,
    REVIEW_LIST,
    split_review_list,
)

VERSION = "evidence-list-v1"


def _assessment(priority: str, disposition: str = "review", **signals: bool) -> dict[str, object]:
    return {
        "unit_id": f"unit-{priority}-{disposition}",
        "priority": priority,
        "disposition": disposition,
        "decision_id": "D",
        "predicate_values": {
            "strong_flow": False,
            "flow_claim": False,
            "agreement": False,
            "shell_semantics": False,
            **signals,
        },
    }


def test_the_profile_loader_and_the_step_name_the_same_lists() -> None:
    assert set(EVIDENCE_LISTS) == set(REVIEW_LISTS)


def test_the_two_top_tiers_are_the_review_list_and_the_rest_the_reference_list() -> None:
    before = [_assessment(priority) for priority in ("P1", "P2", "U", "P3", "P4")]
    after = split_review_list(before, version=VERSION)
    assert [item["review_list"]["list"] for item in after] == [
        REVIEW_LIST,
        REVIEW_LIST,
        REFERENCE_LIST,
        REFERENCE_LIST,
        REFERENCE_LIST,
    ]
    for old, new in zip(before, after, strict=True):
        # Only the entry is added: the unit stays under review at its priority.
        assert {key: value for key, value in new.items() if key != "review_list"} == old
        assert new["review_list"]["version"] == VERSION
        assert new["review_list"]["priority"] == old["priority"]
    assert "không phải mục đã gạn" in after[3]["review_list"]["reason"]


def test_the_entry_names_the_evidence_the_policy_saw() -> None:
    (unit,) = split_review_list(
        [_assessment("P1", strong_flow=True, flow_claim=True, shell_semantics=True)],
        version=VERSION,
    )
    assert unit["review_list"]["evidence"] == ["strong_flow", "flow_claim", "shell_semantics"]


@pytest.mark.parametrize("disposition", ["filtered", "out_of_scope"])
def test_a_unit_that_left_the_review_gets_no_entry(disposition: str) -> None:
    before = [_assessment("P1", disposition), _assessment("P3", disposition)]
    assert split_review_list(before, version=VERSION) == before


def test_without_a_version_nothing_is_marked_and_an_unknown_version_is_refused() -> None:
    before = [_assessment("P1"), _assessment("P3")]
    after = split_review_list(before, version=None)
    assert after == before and after[0] is not before[0]
    with pytest.raises(ValueError, match="Unknown evidence list"):
        split_review_list(before, version="evidence-list-v9")
