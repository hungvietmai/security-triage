"""Per-candidate scope of a partial run (partial_runs per-candidate-v1, command-injection-v0.6).

A partial run keeps every candidate unless the profile scopes it per candidate. With the scope, the
local rule G2 may act on a candidate whose file every tool analysed; a candidate in a skipped file,
an unknown file list, a flow claim or a flow rule keeps the candidate. A complete run decides as
before; only the recorded version names the scope.
"""

from typing import Any

import pytest

from app.triage import adjudicate as adj
from app.triage.reconcile import reconcile_findings
from app.triage.sinks_python import locate_python_sinks

SNAPSHOT = "s" * 64
# app.py line 3: a literal shell command (G2 applies). Line 4: a command built from a name.
SOURCE = 'import os\n\nos.system("clear")\nos.system("ls " + name)\n'
SINKS = locate_python_sinks("app.py", SOURCE)


def _sink(line: int) -> Any:
    return next(sink for sink in SINKS if sink["span"]["startLine"] == line)


def _finding(raw_id: str, rule_id: str, line: int, severity: str) -> dict[str, Any]:
    return {
        "raw_id": raw_id,
        "tool": raw_id.split(":")[0],
        "snapshot_sha256": SNAPSHOT,
        "rule_id": rule_id,
        "reported_path": "app.py",
        "reported_region": dict(_sink(line)["span"]),
        "message": "",
        "raw_result": {"properties": {"issue_severity": severity}},
    }


FINDINGS = [_finding("bandit:0:0", "B605", 3, "LOW"), _finding("bandit:0:1", "B605", 4, "HIGH")]


def _run(
    *,
    complete: bool,
    per_candidate: bool = False,
    unanalysed: frozenset[str] | None = None,
    families: dict[str, str] | None = None,
) -> dict[int, dict[str, Any]]:
    units = reconcile_findings(FINDINGS, SINKS, {"app.py": SOURCE})
    assessments = [
        {
            "unit_id": unit["unit_id"],
            "priority": "P3",
            "finding_evidence": [
                {"raw_id": raw_id, "claim_family": (families or {}).get(raw_id, "audit")}
                for raw_id in unit["raw_finding_ids"]
            ],
            "blocker_proof": {"id": "whole_command_literal_v1"}
            if unit["sink_span"] and unit["sink_span"]["startLine"] == 3
            else None,
        }
        for unit in units
    ]
    result = adj.adjudicate(
        units,
        assessments,
        FINDINGS,
        complete=complete,
        per_candidate=per_candidate,
        unanalysed_files=unanalysed,
    )
    lines = {}
    for unit in units:
        span = unit["sink_span"]
        assert span is not None
        lines[unit["unit_id"]] = span["startLine"]
    return {lines[a["unit_id"]]: a for a in result}


def test_a_complete_run_decides_the_same_with_or_without_the_scope():
    before, after = _run(complete=True), _run(complete=True, per_candidate=True)
    for line in (3, 4):
        assert before[line]["disposition"] == after[line]["disposition"]
        assert {**before[line]["adjudication"], "version": None} == {
            **after[line]["adjudication"],
            "version": None,
        }
    assert before[3]["disposition"] == "filtered" and before[4]["disposition"] == "review"
    assert after[3]["adjudication"]["version"] == adj.PER_CANDIDATE_ADJUDICATION_VERSION
    assert before[3]["adjudication"]["version"] == adj.ADJUDICATION_VERSION


def test_without_the_scope_a_partial_run_keeps_everything():
    result = _run(complete=False, unanalysed=frozenset({"pkg/broken.py"}))
    assert {a["disposition"] for a in result.values()} == {"review"}
    assert {tuple(a["adjudication"]["kept_because"]) for a in result.values()} == {
        (adj.RUN_INCOMPLETE,)
    }


def test_a_syntax_error_in_another_file_lets_g2_act_on_this_one():
    result = _run(complete=False, per_candidate=True, unanalysed=frozenset({"pkg/broken.py"}))
    literal, built = result[3], result[4]
    assert literal["disposition"] == "filtered"
    record = literal["adjudication"]
    assert record["rule"] == adj.LITERAL_COMMAND and record["partial_run"] is True
    assert record["evidence"][-1] == {
        "rule": adj.LITERAL_COMMAND,
        "tool": "security-triage",
        "kind": "partial_run_scope",
        "unanalysed_files": ["pkg/broken.py"],
    }
    assert record["reason"].endswith(adj._PARTIAL_SCOPE_NOTE)
    # A built command has no G2 evidence; the flow rules do not act on a partial run.
    assert built["disposition"] == "review"
    assert adj.RUN_INCOMPLETE in built["adjudication"]["kept_because"]


@pytest.mark.parametrize(
    ("unanalysed", "expected"),
    [
        (frozenset({"app.py"}), adj.FILE_NOT_ANALYSED),  # a tool skipped the candidate's own file
        (frozenset({"./app.py", "pkg/broken.py"}), adj.FILE_NOT_ANALYSED),  # same, with "./"
        (None, adj.RUN_INCOMPLETE),  # the list of skipped files is unknown
    ],
)
def test_missing_data_at_the_candidate_or_an_unknown_list_keeps_it(unanalysed, expected):
    result = _run(complete=False, per_candidate=True, unanalysed=unanalysed)
    assert result[3]["disposition"] == "review"
    assert result[3]["adjudication"]["kept_because"][0] == expected


def test_a_flow_claim_keeps_a_literal_command_on_a_partial_run():
    result = _run(
        complete=False,
        per_candidate=True,
        unanalysed=frozenset({"pkg/broken.py"}),
        families={"bandit:0:0": "flow"},
    )
    assert result[3]["disposition"] == "review"
