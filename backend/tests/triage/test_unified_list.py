"""The unified ranked list (unified-rank-v1): one list, an explicit order, recorded reasons."""

from typing import Any

from app.triage.unified_list import VERSION, rank_units


def unit(unit_id: str, path: str | None = "a.py", line: int = 1) -> dict[str, Any]:
    return {"unit_id": unit_id, "path": path, "sink_span": {"startLine": line}}


def claim(tool: str, family: str, audit: bool, rule: str = "r") -> dict[str, Any]:
    return {
        "raw_id": f"{tool}:0",
        "tool": tool,
        "rule_id": rule,
        "canonical_rule_id": rule,
        "claim_family": family,
        "audit_oriented": audit,
    }


def assessed(unit_id: str, tier: str, claims: list[Any], **more: Any) -> dict[str, Any]:
    return {
        "unit_id": unit_id,
        "priority": tier,
        "disposition": "review",
        "finding_evidence": claims,
        **more,
    }


CONDITIONAL = {
    "decision": "kept",
    "rule_decision": "filter",
    "code": "conditionally_safe_kept_in_cautious_mode",
    "assumptions": [{"id": "program_search_path"}],
}


def test_every_unit_under_review_is_on_one_list_in_the_documented_order():
    units = [unit("pattern-p3"), unit("flow-p3"), unit("flow-p1"), unit("cond-p3"), unit("gone")]
    assessments = [
        assessed(
            "pattern-p3", "P3", [claim("bandit", "audit", True), claim("semgrep", "audit", True)]
        ),
        assessed("flow-p3", "P3", [claim("codeql", "flow", False, "py/command-line-injection")]),
        assessed("flow-p1", "P1", [claim("codeql", "flow", False, "py/x")]),
        assessed("cond-p3", "P3", [claim("bandit", "audit", True)], cell_policy=CONDITIONAL),
        {
            **assessed("gone", "P1", []),
            "disposition": "filtered",
            "review_list": {"list": "review"},
        },
    ]
    ranked = rank_units(units, assessments, complete=True)
    order = sorted((a["review_list"]["rank"], a["unit_id"]) for a in ranked if "review_list" in a)
    assert order == [(1, "flow-p1"), (2, "flow-p3"), (3, "pattern-p3"), (4, "cond-p3")]
    assert all(a["review_list"]["list"] == "review" for a in ranked if "review_list" in a)
    assert all(a["review_list"]["version"] == VERSION for a in ranked if "review_list" in a)
    # A filtered unit gets no entry, and loses one it had.
    assert "review_list" not in ranked[4]
    # Nothing but the list entry changes.
    for before, after in zip(assessments, ranked, strict=True):
        assert {k: v for k, v in after.items() if k != "review_list"} == {
            k: v for k, v in before.items() if k != "review_list"
        }


def test_the_reasons_say_what_raised_what_lowered_and_what_did_not_count():
    units = [unit("a"), unit("b"), unit("c")]
    assessments = [
        assessed(
            "a", "P2", [claim("codeql", "flow", False, "py/x"), claim("bandit", "audit", True)]
        ),
        assessed("b", "P2", [claim("bandit", "audit", True), claim("semgrep", "audit", True)]),
        assessed("c", "P2", [claim("bandit", "audit", True)], cell_policy=CONDITIONAL),
    ]
    by_id = {a["unit_id"]: a["review_list"] for a in rank_units(units, assessments, complete=False)}
    assert by_id["a"]["rank_reasons"] == [
        {"effect": "raise", "code": "non_audit_flow_claim", "evidence": ["py/x"]},
        {"effect": "none", "code": "member_tier", "evidence": ["P2"]},
        {"effect": "none", "code": "run_incomplete_no_lowering", "evidence": []},
    ]
    # Two tools on the same syntactic pattern are one piece of evidence: nothing is raised.
    assert {
        "effect": "none",
        "code": "same_pattern_counts_once",
        "evidence": ["bandit", "semgrep"],
    } in (by_id["b"]["rank_reasons"])
    assert by_id["b"]["rank_key"] == [1, 1, 0]
    assert {
        "effect": "lower",
        "code": "conditionally_safe_under_assumptions",
        "evidence": ["program_search_path"],
    } in by_id["c"]["rank_reasons"]
    assert by_id["c"]["rank_key"] == [1, 1, 1] and by_id["c"]["priority"] == "P2"
    assert by_id["a"]["reason"].startswith("Vị trí 1/3")


def test_a_unit_kept_for_insufficient_evidence_keeps_its_place_and_ties_break_by_place():
    insufficient = {"decision": "kept", "rule_decision": "filter", "code": "no_stored_proof"}
    units = [unit("z", "b.py", 9), unit("y", "a.py", 9), unit("x", "a.py", 2), unit("w", None, 0)]
    units[3]["sink_span"] = None
    assessments = [
        assessed("z", "U", [], cell_policy=insufficient),
        assessed("y", "U", []),
        assessed("x", "U", []),
        assessed("w", "weird", []),
    ]
    ranked = {a["unit_id"]: a["review_list"] for a in rank_units(units, assessments, complete=True)}
    assert [ranked[name]["rank"] for name in ("x", "y", "z", "w")] == [1, 2, 3, 4]
    assert {
        "effect": "none",
        "code": "not_enough_evidence_no_lowering",
        "evidence": ["no_stored_proof"],
    } in ranked["z"]["rank_reasons"]
