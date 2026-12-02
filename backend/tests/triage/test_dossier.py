"""The evidence dossier (`app.triage.dossier`): what each part cites, and what it never cites.

Hand-written records in the shapes the members store; no tool, no file.
"""

from typing import Any

from app.triage import dossier

COVERAGE = dossier.coverage_record({"bandit": "completed", "codeql": "completed"}, {}, None)


def unit(line: int = 5, **more: Any) -> dict[str, Any]:
    return {
        "unit_id": "u1",
        "path": "app.py",
        "sink_span": {"startLine": line, "endLine": line},
        "sink_kind": "subprocess.run",
        "callee": "subprocess.run",
        "raw_finding_ids": ["bandit:0:0", "codeql:0:0"],
        **more,
    }


def finding(raw_id: str, rule: str, line: int = 5, **raw: Any) -> dict[str, Any]:
    return {
        "raw_id": raw_id,
        "tool": raw_id.split(":")[0].split("-")[0],
        "rule_id": rule,
        "reported_path": "app.py",
        "reported_region": {"startLine": line},
        "raw_result": raw,
    }


def flow(*places: tuple[str, int]) -> dict[str, Any]:
    steps = [
        {
            "location": {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line},
                }
            }
        }
        for uri, line in places
    ]
    return {"codeFlows": [{"threadFlows": [{"locations": steps}]}]}


def build(assessment: dict[str, Any], findings: list[dict[str, Any]], **more: Any) -> Any:
    return dossier.build(
        more.pop("unit", unit()),
        assessment,
        {item["raw_id"]: item for item in findings},
        family="command-injection",
        language="python",
        member="command-injection-py-min-v0.1",
        policy_version="shared-safety-v1",
        mode="cautious",
        coverage=more.pop("coverage", COVERAGE),
    )


KEPT = {"status": "kept", "rules": [], "kept_because": ["no_refuting_evidence"]}


def test_a_flow_claim_cites_its_source_and_its_endpoint_with_file_and_line():
    claim = {
        "raw_id": "codeql:0:0",
        "tool": "codeql",
        "rule_id": "py/command-line-injection",
        "canonical_rule_id": "py/command-line-injection",
        "claim_family": "flow",
        "audit_oriented": False,
        "trace_length": 4,
        "source_location": {"path": "views.py", "span": {"startLine": 8, "endLine": 8}},
        "endpoint_location": {"path": "app.py", "span": {"startLine": 5, "endLine": 5}},
    }
    record = build(
        {
            "unit_id": "u1",
            "disposition": "review",
            "priority": "P1",
            "adjudication": KEPT,
            "finding_evidence": [claim],
        },
        [finding("bandit:0:0", "B603"), finding("codeql:0:0", "py/command-line-injection")],
    )
    cited = {(i["kind"], i["path"], i["line"], i["from"]) for i in record["code_evidence"]}
    assert cited == {
        ("alert_region", "app.py", 5, "bandit:0:0"),
        ("alert_region", "app.py", 5, "codeql:0:0"),
        ("flow_source", "views.py", 8, "codeql:0:0"),
        ("flow_endpoint", "app.py", 5, "codeql:0:0"),
    }
    assert next(i for i in record["code_evidence"] if i["kind"] == "flow_source")["steps"] == 4
    assert [(s["tool"], s["rule_id"], s["origin"], s["kind"]) for s in record["sources"]] == [
        ("bandit", "B603", "upstream", "pattern"),
        ("codeql", "py/command-line-injection", "upstream", "flow"),
    ]
    # No rule proposed to filter: nothing to condition, nothing assumed, and it says so.
    assert record["conditions"] == [] and record["assumptions"] == []
    assert record["decision"]["policy"] == {
        "version": "shared-safety-v1",
        "mode": "cautious",
        "decision": "kept",
        "code": "rule_kept",
        "state": None,
        "evidence_state": None,
    }
    assert not dossier.traceable(record["code_evidence"])


def test_the_ends_of_a_tools_own_code_flow_are_cited_only_when_it_ends_at_the_alert():
    ranked = {"unit_id": "u1", "disposition": "review", "priority": "U", "adjudication": KEPT}
    same_tree = finding(
        "codeql:0:0", "py/sql-injection", **flow(("db/models.py", 8), ("app.py", 5))
    )
    record = build(ranked, [finding("bandit:0:0", "B608"), same_tree])
    ends = [(i["kind"], i["path"], i["line"], i["steps"]) for i in record["code_evidence"][2:]]
    assert ends == [("flow_source", "db/models.py", 8, 2), ("flow_endpoint", "app.py", 5, 2)]
    for places in (
        # The flow ends elsewhere than the alert: its file names may follow another convention.
        (("db/models.py", 8), ("src/app.py", 5)),
        (("db/models.py", 8), ("app.py", 6)),
        # Not a path inside the snapshot.
        (("db/models.py", 8), ("file:///tmp/scan-x/source/app.py", 5)),
    ):
        other = finding("codeql:0:0", "py/sql-injection", **flow(*places))
        kinds = [
            i["kind"]
            for i in build(ranked, [finding("bandit:0:0", "B608"), other])["code_evidence"]
        ]
        assert kinds == ["alert_region", "alert_region"], places
    # A source outside the snapshot is not cited; the endpoint still is.
    outside = finding("codeql:0:0", "py/sql-injection", **flow(("/usr/lib/x.py", 1), ("app.py", 5)))
    kinds = [
        i["kind"] for i in build(ranked, [finding("bandit:0:0", "B608"), outside])["code_evidence"]
    ]
    assert kinds == ["alert_region", "alert_region", "flow_endpoint"]
    for uri in ("../x.py", "C:/x.py", "a/../../x.py", "", None):
        assert dossier._relative(uri) is None
    assert dossier._relative("./a/b.py") == "a/b.py"


def decided(code: str, state: str, decision: str, **more: Any) -> dict[str, Any]:
    return {
        "unit_id": "u1",
        "disposition": "filtered" if decision == "filtered" else "review",
        "priority": "P3",
        "review_list": {
            "list": "reference",
            "version": "evidence-list-py-v1",
            "reason": "one tool",
        },
        "adjudication": {
            "status": "filtered",
            "rules": ["G8_CONSTANT_ARGV"],
            "kept_because": [],
            "evidence": [
                {
                    "rule": "G8_CONSTANT_ARGV",
                    "id": "constant_argv_v1",
                    "elements": [
                        {"span": {"startLine": 5}, "kind": "literal", "text": '"/usr/bin/id"'},
                        {"span": {"startLine": 5}, "kind": "literal", "text": '"-u"'},
                    ],
                    "assumptions": "trusted runtime (A1)",
                }
            ],
        },
        "policy_decision": {
            "rule_decision": "filter",
            "decision": decision,
            "code": code,
            "state": state,
            "evidence_state": state,
            "assumptions": more.get("assumptions", []),
            "gaps": more.get("gaps", []),
            "proofs": more.get("proofs", []),
        },
    }


def test_a_proposal_cites_its_constants_and_channels_and_names_what_is_not_determined():
    channels = {
        "cwd": {
            "state": "unknown",
            "reason": "passed, not a constant",
            "path": "app.py",
            "line": 6,
        },
        "stdin": {"state": "proven", "text": "subprocess.DEVNULL", "path": "app.py", "line": 5},
        "input": {"state": "not_passed", "consequence": "inherited: not a proven value"},
    }
    record = build(
        decided(
            "execution_inputs_not_recorded",
            "not_enough_evidence",
            "kept",
            proofs=[{"id": "argv-inputs-v2", "path": "app.py", "channels": channels}],
        ),
        [finding("bandit:0:0", "B603")],
        unit=unit(raw_finding_ids=["bandit:0:0"]),
    )
    cited = [
        (i["kind"], i["line"], i.get("channel"), i.get("text")) for i in record["code_evidence"]
    ]
    assert cited == [
        ("alert_region", 5, None, None),
        # Both elements of the constant command, although they are on one line.
        ("constant", 5, None, '"/usr/bin/id"'),
        ("constant", 5, None, '"-u"'),
        ("channel_not_determined", 6, "cwd", None),
        ("channel_value", 5, "stdin", "subprocess.DEVNULL"),
    ]
    assert record["conditions"] == [
        {"kind": "rule_condition", "rule": "G8_CONSTANT_ARGV", "text": "trusted runtime (A1)"},
        {
            "kind": "evidence_missing",
            "id": "execution_input_cwd_not_determined",
            "path": "app.py",
            "line": 6,
            "reason": "passed, not a constant",
        },
    ]
    decision = record["decision"]
    assert (decision["final"], decision["differs_from_rule_proposal"]) == ("review", True)
    assert decision["rule_proposal"]["rules"] == ["G8_CONSTANT_ARGV"]
    assert record["priority"] == {
        "list": "reference",
        "list_rule": "evidence-list-py-v1",
        "list_reason": "one tool",
        "tier": "P3",
        "tier_reason": None,
        "rank": None,
    }
    # A proof that could not be read establishes nothing, and the dossier says which.
    unread = build(
        decided(
            "execution_inputs_not_recorded",
            "not_enough_evidence",
            "kept",
            proofs=[{"id": "argv-inputs-v2", "not_read": "source_differs_from_the_proof"}],
        ),
        [finding("bandit:0:0", "B603")],
        unit=unit(raw_finding_ids=["bandit:0:0"]),
    )
    assert unread["conditions"][-1] == {
        "kind": "evidence_missing",
        "id": "argv-inputs-v2_not_read",
        "reason": "source_differs_from_the_proof",
    }


def test_only_a_proof_makes_a_removal_traceable_and_only_recorded_steps_cover_it():
    removed = build(
        decided("safe_on_evidence", "safe_on_evidence", "filtered"),
        [finding("bandit:0:0", "B603")],
        unit=unit(raw_finding_ids=["bandit:0:0"]),
    )
    assert removed["decision"]["final"] == "filtered"
    assert removed["priority"]["list"] is None
    assert dossier.traceable(removed["code_evidence"])
    assert dossier.coverage_known(removed["coverage"])
    assert not dossier.traceable([{"kind": "alert_region", "path": "app.py", "line": 5}])
    assert not dossier.traceable([{"kind": "channel_not_determined", "path": "app.py", "line": 5}])
    assert not dossier.traceable([{"kind": "flow_source", "path": "app.py", "line": 5}])
    states = {
        (): ("unknown", None),
        (("bandit", "completed"),): ("complete", True),
        (("bandit", "completed"), ("codeql", "partial")): ("partial", None),
        (("bandit", "completed"), ("codeql", "failed")): ("failed", None),
        (("bandit", "not_run"),): ("failed", None),
    }
    for steps, (state, complete) in states.items():
        record = dossier.coverage_record(dict(steps), {}, None)
        assert (record["state"], record["file_complete"]) == (state, complete)
        assert dossier.coverage_known(record) is (state == "complete")
    partial = dossier.coverage_record({"codeql": "partial"}, {"codeql": "analysed"}, True)
    assert dossier.coverage_known(partial) and partial["files"] == {"codeql": "analysed"}
    assert not dossier.coverage_known(
        dossier.coverage_record({"codeql": "partial"}, {"codeql": "failed"}, False)
    )
    # A partial run adds the condition the removal then rests on.
    conditions = build(
        decided("safe_on_evidence", "safe_on_evidence", "filtered"),
        [finding("bandit:0:0", "B603")],
        unit=unit(raw_finding_ids=["bandit:0:0"]),
        coverage=partial,
    )["conditions"]
    assert conditions[-1] == {
        "kind": "file_analysed_in_partial_steps",
        "files": {"codeql": "analysed"},
    }


def test_a_unit_without_a_place_or_a_source_is_absent_in_those_parts():
    bare: dict[str, Any] = {"unit_id": "u1", "path": None, "raw_finding_ids": []}
    record = dossier.build(
        bare,
        {"unit_id": "u1", "disposition": "review"},
        {},
        family="unassigned",
        language="python",
        member=None,
        policy_version="shared-safety-v1",
        mode="cautious",
        coverage=dossier.coverage_record({}, {}, None),
    )
    present = {part: dossier.present(record, part) for part in dossier.PARTS}
    assert present == {
        "sources": False,
        "location": False,
        "code_evidence": False,
        "conditions": False,
        "assumptions": False,
        "coverage": False,
        "priority": False,
        "decision": True,
    }
