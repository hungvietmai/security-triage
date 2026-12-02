"""List variants L0 (unified-list-v0) and L1 (unified-rank-v2); unified-rank-v1 has its own file."""

from typing import Any

import pytest

from app.triage import unified_list as ul


def claim(tool: str, rule: str, family: str, audit: bool | None) -> dict[str, Any]:
    return {
        "tool": tool,
        "rule_id": rule,
        "canonical_rule_id": rule,
        "claim_family": family,
        "audit_oriented": audit,
    }


BANDIT = claim("bandit", "B602", "audit", True)
SEMGREP_COPY = claim("semgrep", "subprocess-shell-true", "audit", True)
SEMGREP_PORT = claim("semgrep", "detect-child-process", "flow", True)  # an audit rule in taint mode
CODEQL_FLOW = claim("codeql", "py/command-line-injection", "flow", False)
SEMGREP_FLOW = claim("semgrep", "tainted-shell", "flow", False)


def unit(name: str, line: int) -> dict[str, Any]:
    return {"unit_id": name, "path": "app.py", "sink_span": {"startLine": line}}


def assessed(name: str, tier: str, *claims: dict[str, Any], **more: Any) -> dict[str, Any]:
    return {
        "unit_id": name,
        "priority": tier,
        "disposition": "review",
        "finding_evidence": list(claims),
        "review_list": {"version": "evidence-list-py-v2", "list": "reference"},
        **more,
    }


UNITS = [unit("a", 10), unit("b", 20), unit("c", 30), unit("d", 40), unit("e", 50)]
ASSESSMENTS = [
    # Two tools, one syntactic pattern: one piece of evidence, whatever the member's tier says.
    assessed("a", "P1", BANDIT, SEMGREP_COPY),
    assessed("b", "P3", CODEQL_FLOW),
    assessed("c", "P2", BANDIT, CODEQL_FLOW, SEMGREP_FLOW),
    assessed("d", "P4", BANDIT, disposition="filtered"),
    assessed("e", "P2", BANDIT, SEMGREP_PORT),
]


def ranks(version: str, assessments: list[dict[str, Any]] = ASSESSMENTS) -> dict[str, Any]:
    ranked = ul.rank_units(UNITS, assessments, complete=True, version=version)
    assert [item["unit_id"] for item in ranked] == [item["unit_id"] for item in assessments]
    return {item["unit_id"]: item.get("review_list") for item in ranked}


def test_l0_puts_every_unit_under_review_on_one_list_in_the_order_of_its_place():
    entries = ranks(ul.PLAIN_VERSION)
    assert entries["d"] is None  # filtered: no entry, as under the split
    assert {name: entry["rank"] for name, entry in entries.items() if entry} == {
        "a": 1,
        "b": 2,
        "c": 3,
        "e": 4,
    }
    for entry in filter(None, entries.values()):
        assert (entry["version"], entry["list"], entry["rank_key"]) == (
            "unified-list-v0",
            "review",
            [],
        )
        assert [reason["code"] for reason in entry["rank_reasons"]] == ["no_ranking"]


def test_l1_ranks_by_mechanism_and_independent_pieces_and_never_by_the_number_of_tools():
    entries = ranks(ul.MECHANISM_VERSION)
    # c: a pattern and two distinct flow rules; b: one flow rule; a and e: one pattern each.
    assert [
        name
        for name, _ in sorted(
            ((n, e["rank"]) for n, e in entries.items() if e), key=lambda item: item[1]
        )
    ] == ["c", "b", "a", "e"]
    reasons = {
        name: {r["code"]: r for r in entry["rank_reasons"]}
        for name, entry in entries.items()
        if entry
    }
    assert reasons["c"]["independent_pieces"]["evidence"] == [
        "flow:py/command-line-injection",
        "flow:tainted-shell",
        "pattern",
    ]
    assert reasons["c"]["independent_pieces"]["effect"] == ul.RAISE
    # Bandit's test and the Semgrep rule for the same syntax are one piece and raise nothing.
    assert reasons["a"]["independent_pieces"] == {
        "effect": ul.NO_EFFECT,
        "code": "independent_pieces",
        "evidence": ["pattern"],
    }
    assert reasons["a"]["same_pattern_counts_once"]["evidence"] == ["bandit", "semgrep"]
    # A port of an audit rule run in taint mode is still an audit-oriented rule: one piece.
    assert reasons["e"]["independent_pieces"]["evidence"] == ["pattern"]
    assert "non_audit_flow_claim" not in reasons["e"]
    # The member's tier is recorded and not used: the P1 unit comes after the P3 unit.
    assert reasons["a"]["member_tier_not_used"]["evidence"] == ["P1"]
    assert entries["a"]["rank"] > entries["b"]["rank"]
    assert all(entry["list"] == "review" for entry in entries.values() if entry)


def test_l1_reads_the_optional_rank_reason_of_an_evidence_step_and_the_policy():
    def reason(state: str) -> dict[str, Any]:
        return {
            "rank_reasons": [
                {"reason": "sql_text_not_executed", "state": state, "uses": ["logged"]}
            ]
        }

    conditional = {
        "decision": "kept",
        "rule_decision": "filter",
        "code": "conditionally_safe_kept_in_cautious_mode",
        "assumptions": [{"id": "program_search_path"}],
    }
    assessments = [
        assessed("a", "U", BANDIT, adjudication=reason("safe_on_evidence")),
        assessed("b", "U", BANDIT, adjudication=reason("conditionally_safe")),
        assessed("c", "U", BANDIT, cell_policy=conditional),
        assessed("d", "U", BANDIT),
        assessed("e", "U", BANDIT, adjudication={"rank_reasons": [{"reason": "other"}]}),
    ]
    entries = ranks(ul.MECHANISM_VERSION, assessments)
    order = sorted(entries, key=lambda name: entries[name]["rank"])
    # No lowering reason first; conditional under the policy; then the SQL text that is not
    # executed, conditionally so before so on evidence. Every unit stays on the list.
    assert order == ["d", "e", "c", "b", "a"]
    lowered = {r["code"]: r for r in entries["a"]["rank_reasons"]}["sql_text_not_executed"]
    assert lowered == {
        "effect": ul.LOWER,
        "code": "sql_text_not_executed",
        "evidence": ["safe_on_evidence", "logged"],
    }
    assert all(entry["list"] == "review" for entry in entries.values())
    # unified-rank-v1 does not read the optional reason.
    first = ranks(ul.VERSION, assessments)
    assert all(
        reason["code"] != "sql_text_not_executed"
        for entry in first.values()
        for reason in entry["rank_reasons"]
    )


def test_a_rule_and_its_port_in_another_tool_are_one_piece_of_evidence():
    from app.triage.contribution import independent_evidence

    original = claim("codeql", "py/command-line-injection", "flow", False)
    port = {
        **claim("semgrep", "st-port-of-command-line-injection", "flow", False),
        "rule_origin": "py/command-line-injection",
    }
    same_id = claim("semgrep", "py/command-line-injection", "flow", False)
    for pair in ([original, port], [original, same_id]):
        assert independent_evidence(pair) == {
            "pattern": 0,
            "flow_rules": ["py/command-line-injection"],
            "pieces": 1,
        }
        entry = ranks(ul.MECHANISM_VERSION, [assessed("a", "P1", *pair)])["a"]
        pieces = {r["code"]: r for r in entry["rank_reasons"]}["independent_pieces"]
        assert pieces["evidence"] == ["flow:py/command-line-injection"]
        assert pieces["effect"] == ul.NO_EFFECT
    # Two rules of two origins are two pieces.
    assert independent_evidence([original, SEMGREP_FLOW])["pieces"] == 2


def test_an_unknown_list_version_is_refused_and_the_versions_are_the_cells_policies():
    from app.scanners import cells

    assert set(ul.VERSIONS) == set(cells.UNIFIED_POLICIES)
    with pytest.raises(ValueError, match="Unknown unified list"):
        ul.rank_units(UNITS, ASSESSMENTS, complete=True, version="unified-rank-v9")
