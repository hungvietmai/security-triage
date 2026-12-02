"""The per-unit contribution record (contribution-record-v0.2) and the merge-off view."""

from typing import Any

from app.triage import contribution as co


def facts(**changes: Any) -> co.CellFacts:
    base: dict[str, Any] = {
        "cell_id": "cell-x",
        "cell_sha256": "f" * 64,
        "family": "command-injection",
        "language": "python",
        "list_policy": "member",
        "threat_mode": "as-measured",
        "safety_policy": None,
        "review_scope": "review-scope-v1",
        "merge": True,
        "derivation": None,
        "source_of": lambda tool, rule: (
            {"id": tool, "rule_set": f"{tool}-set", "level": "B1"} if tool != "eslint" else None
        ),
    }
    return co.CellFacts(**{**base, **changes})


UNIT = {
    "unit_id": "u1",
    "snapshot_sha256": "s" * 64,
    "path": "a/b.py",
    "sink_span": {"startLine": 12, "endLine": 14},
    "raw_finding_ids": ["bandit:0:1", "semgrep:0:2", "eslint:0:3"],
    "tools": ["semgrep", "bandit"],
    "mappings": [
        {"raw_id": "bandit:0:1", "tool": "bandit", "mapping_method": "containment"},
        {"raw_id": "semgrep:0:2", "tool": "semgrep", "mapping_method": "explicit_link"},
    ],
}
FINDINGS = {
    "bandit:0:1": {"raw_id": "bandit:0:1", "tool": "bandit", "rule_id": "B607"},
    "semgrep:0:2": {
        "raw_id": "semgrep:0:2",
        "tool": "semgrep",
        "rule_id": "tmp.x.subprocess-shell-true",
    },
}
CLAIMS = [
    {
        "raw_id": "bandit:0:1",
        "tool": "bandit",
        "canonical_rule_id": "B607",
        "claim_family": "audit",
        "audit_oriented": True,
    },
    {
        "raw_id": "semgrep:0:2",
        "tool": "semgrep",
        "canonical_rule_id": "subprocess-shell-true",
        "claim_family": "audit",
        "audit_oriented": True,
    },
]
FILTERED = {
    "unit_id": "u1",
    "priority": "P3",
    "disposition": "filtered",
    "reconciler_version": "reconcile-v0.1",
    "finding_evidence": CLAIMS,
    "candidate": {"key": "k", "unit_ids": ["u1"]},
    "adjudication": {
        "status": "filtered",
        "rule": "G8_CONSTANT_ARGV",
        "rules": ["G8_CONSTANT_ARGV"],
        "kept_because": [],
        "version": "adjudicate-v0.7-per-reason",
        "reasons": [
            {
                "raw_id": "bandit:0:1",
                "status": "refuted_under_assumption",
                "refuted_by": "G8_CONSTANT_ARGV",
            }
        ],
    },
}


def test_a_filtered_merged_unit_states_who_found_it_what_merged_and_which_rule_filtered():
    record = co.contribution_record(UNIT, FILTERED, FINDINGS, facts())
    assert record["schema"] == co.SCHEMA
    assert record["location"] == {
        "path": "a/b.py",
        "start_line": 12,
        "end_line": 14,
        "basis": "sink_span",
    }
    assert record["merged_unit_id"] == "u1"
    assert record["found_by"][0] == {
        "raw_id": "bandit:0:1",
        "tool": "bandit",
        "rule_id": "B607",
        "source_id": "bandit",
        "rule_set": "bandit-set",
        "level": "B1",
        "claim_family": "audit",
        "audit_oriented": True,
    }
    # An alert no declared source claims, and without a stored finding, is still listed.
    assert record["found_by"][2]["tool"] == "eslint" and record["found_by"][2]["source_id"] is None
    assert record["merge"]["alerts"] == 3 and record["merge"]["methods"] == [
        "containment",
        "explicit_link",
    ]
    # Two pattern tools on one call: one piece of evidence.
    assert record["merge"]["independent_evidence"] == {"pattern": 1, "flow_rules": [], "pieces": 1}
    assert record["adjudication"]["rule_decision"] == "filter"
    assert record["evidence"]["state"] == "not_derived"
    assert record["threat_model"] == {
        "mode": "as-measured",
        "policy": None,
        "decision": None,
        "code": None,
    }
    assert [(e["kind"], e["component"]) for e in record["effects"]] == [
        ("filtered_with_evidence", "G8_CONSTANT_ARGV"),
        ("merged", "reconcile-v0.1"),
    ]
    assert record["final"] == {"disposition": "filtered", "list": None}


def test_the_five_kinds_of_contribution_stay_apart():
    policy = {
        "version": "shared-safety-v1",
        "decision": "kept",
        "rule_decision": "filter",
        "code": "conditionally_safe_kept_in_cautious_mode",
        "evidence_state": "conditional",
        "assumptions": [{"id": "program_search_path"}],
        "gaps": ["g"],
        "steps": {"sink-locator": "completed"},
        "derivation": "d",
    }
    kept = {
        **FILTERED,
        "disposition": "review",
        "cell_policy": policy,
        "review_list": {
            "version": "unified-rank-v1",
            "list": "review",
            "rank": 2,
            "rank_reasons": [{"code": "x"}],
        },
    }
    cautious = facts(
        list_policy="unified-rank-v1", threat_mode="cautious", safety_policy="shared-safety-v1"
    )
    record = co.contribution_record(UNIT, kept, FINDINGS, cautious)
    assert record["evidence"] == {
        "state": "conditional",
        "policy_state": None,
        "analysis_assumptions": None,
        "proofs": [],
        "file_coverage": {},
        "assumptions": [{"id": "program_search_path"}],
        "gaps": [{"id": "g"}],
        "steps": {"sink-locator": "completed"},
        "derivation": "d",
    }
    assert record["threat_model"]["code"] == "conditionally_safe_kept_in_cautious_mode"
    assert record["list"] == {
        "policy": "unified-rank-v1",
        "version": "unified-rank-v1",
        "list": "review",
        "rank": 2,
        "rank_reasons": [{"code": "x"}],
    }
    assert [e["kind"] for e in record["effects"]] == ["merged", "kept_by_policy"]
    reference = {
        **FILTERED,
        "disposition": "review",
        "adjudication": {"status": "kept", "rules": []},
    }
    reference["review_list"] = {"version": "evidence-list-py-v2", "list": "reference"}
    moved = co.contribution_record(UNIT, reference, FINDINGS, cautious)
    assert [e["kind"] for e in moved["effects"]] == ["merged", "moved_to_reference"]
    assert moved["evidence"]["state"] == "not_applicable"
    assert moved["final"] == {"disposition": "review", "list": "reference"}
    scoped = co.contribution_record(
        UNIT, {**reference, "disposition": "out_of_scope"}, FINDINGS, facts()
    )
    assert [e["kind"] for e in scoped["effects"]] == ["merged", "out_of_scope"]
    assert scoped["scope"] == {"scope": "review-scope-v1", "out_of_scope": True}
    switched = {
        **FILTERED,
        "disposition": "review",
        "cell_switch": {"rules": ["G2_LITERAL_COMMAND"], "mechanism": "veto"},
    }
    vetoed = co.contribution_record(UNIT, switched, FINDINGS, facts())
    assert vetoed["effects"][-1] == {
        "kind": "kept_by_switch",
        "component": "G2_LITERAL_COMMAND",
        "mechanism": "veto",
    }
    undecided = {**kept, "cell_policy": {"rule_decision": "keep", "decision": "kept"}}
    assert co.contribution_record(UNIT, undecided, FINDINGS, cautious)["evidence"]["state"] == (
        "not_applicable"
    )


def test_evidence_pieces_and_locations():
    flow = {"claim_family": "flow", "audit_oriented": False, "canonical_rule_id": "py/x"}
    audit_flow = {"claim_family": "flow", "audit_oriented": True, "rule_id": "detect-child-process"}
    assert co.independent_evidence([flow, flow, audit_flow]) == {
        "pattern": 1,
        "flow_rules": ["py/x"],
        "pieces": 2,
    }
    assert co.independent_evidence([]) == {"pattern": 0, "flow_rules": [], "pieces": 0}
    reported = {"path": "x.js", "sink_span": None, "reported_region": {"startLine": 3}}
    assert co.location_of(reported) == {
        "path": "x.js",
        "start_line": 3,
        "end_line": 3,
        "basis": "reported_region",
    }
    assert co.location_of({"path": None})["basis"] == "none"


def test_the_merge_off_view_gives_one_unit_per_alert_that_still_joins_its_merged_unit():
    units, assessments = co.split_alerts([UNIT], [FILTERED])
    assert len(units) == len(assessments) == 3
    assert {u["merged_unit_id"] for u in units} == {"u1"}
    assert len({u["unit_id"] for u in units}) == 3
    assert units[0]["unit_id"] == co.split_unit_id("u1", "bandit:0:1")
    assert [u["raw_finding_ids"] for u in units] == [
        ["bandit:0:1"],
        ["semgrep:0:2"],
        ["eslint:0:3"],
    ]
    assert units[0]["tools"] == ["bandit"] and units[2]["tools"] == ["semgrep", "bandit"]
    # Each split unit inherits the merged unit's assessment; only its own claim stays with it.
    assert all(a["disposition"] == "filtered" for a in assessments)
    assert [len(a["finding_evidence"]) for a in assessments] == [1, 1, 0]
    record = co.contribution_record(units[0], assessments[0], FINDINGS, facts(merge=False))
    assert record["merged_unit_id"] == "u1" and record["merge"]["applied"] is False
    assert [e["kind"] for e in record["effects"]] == ["filtered_with_evidence"]
