"""review-scope-v1: which paths are test code, and what leaving the review list changes."""

from typing import Any

import pytest

from app.scanners.profile import REVIEW_SCOPES as LOADER_SCOPES
from app.triage.review_scope import (
    OUT_OF_SCOPE,
    REVIEW_SCOPES,
    SCOPE_CONDITION,
    SCOPE_DECISION,
    apply_review_scope,
    outside,
)

SCOPE = "review-scope-v1"


def test_the_loader_knows_the_same_scopes():
    assert set(REVIEW_SCOPES) == LOADER_SCOPES


@pytest.mark.parametrize(
    "path",
    [
        "tests/test_db.py",
        "tests/helpers/db.py",
        "pkg/test/db.py",
        "pkg/testing/db.py",
        "pkg/io/tests/test_sql.py",
        "test_db.py",
        "pkg/test_db.py",
        "pkg/db_test.py",
        "conftest.py",
        "pkg/conftest.py",
        "./tests/db.py",
        "tests\\db.py",
    ],
)
def test_test_code_is_outside_the_scope(path):
    assert outside(path, SCOPE)


@pytest.mark.parametrize(
    "path",
    [
        "db.py",
        "pkg/latest/db.py",
        "pkg/attestation.py",
        "pkg/contest.py",
        "pkg/tests_helper/db.py",
        "pkg/testdata.py",
        "examples/persistence/postgres_store.py",
        "wsgidav/samples/mysql_dav_provider.py",
        "datasette/fixtures.py",
        "pkg/test_db.js",
        None,
    ],
)
def test_other_code_is_inside_the_scope(path):
    assert not outside(path, SCOPE)


def _unit(unit_id: str, path: str) -> dict[str, Any]:
    return {"unit_id": unit_id, "path": path}


def _assessment(unit_id: str) -> dict[str, Any]:
    return {
        "unit_id": unit_id,
        "priority": "U",
        "disposition": "review",
        "decision_id": "K10_DETECTED_KEPT",
        "matched_conditions": ["detected", "no_filter_condition"],
        "reason": "kept",
        "adjudication": {"status": "kept", "reason": "kept"},
    }


def test_only_units_in_test_code_change_and_only_their_disposition_and_reason():
    units = [_unit("a", "db.py"), _unit("b", "tests/test_db.py")]
    before = [_assessment("a"), _assessment("b")]
    after = apply_review_scope(units, before, scope=SCOPE)
    assert after[0] == before[0]
    moved = after[1]
    assert moved["disposition"] == OUT_OF_SCOPE and moved["decision_id"] == SCOPE_DECISION
    assert moved["matched_conditions"] == ["detected", "no_filter_condition", SCOPE_CONDITION]
    assert "tests/test_db.py" in moved["reason"] and SCOPE in moved["reason"]
    assert moved["review_scope"]["scope"] == SCOPE and moved["review_scope"]["outside"] is True
    unchanged = {
        k: v
        for k, v in moved.items()
        if k not in {"disposition", "decision_id", "matched_conditions", "reason", "review_scope"}
    }
    assert unchanged == {
        k: v
        for k, v in before[1].items()
        if k not in {"disposition", "decision_id", "matched_conditions", "reason"}
    }
    # The input is not changed in place.
    assert before[1]["disposition"] == "review"


def test_without_a_scope_nothing_changes_and_an_unknown_scope_is_refused():
    units = [_unit("b", "tests/test_db.py")]
    before = [_assessment("b")]
    assert apply_review_scope(units, before, scope=None) == before
    with pytest.raises(ValueError, match="Unknown review scope"):
        apply_review_scope(units, before, scope="review-scope-v0")
