"""Adjudication reason by reason (reasons per-reason-v1, profile command-injection-v0.7).

Every alert of a candidate is one reason with its own ledger status; a candidate is filtered only
when every reason is refuted. The cases: two flows where only one is refuted (kept, the ledger
says which), both refuted (filtered), a failed evidence step (kept, not checked), a constant
argument list proven by both sources (G8, with B607 answered under assumption A1), the same proof
against a flow claim (kept, contradicted), Semgrep missing an element, a wildcard reason, and the
per-candidate scope of a partial run.
"""

from typing import Any

from app.triage import adjudicate as adj
from app.triage.argv_proof import argv_evidence_index, constant_argv_proofs
from app.triage.reconcile import reconcile_findings
from app.triage.sinks_python import locate_python_sinks

SNAPSHOT = "s" * 64
SOURCE = (
    "import subprocess\n"
    "\n"
    'subprocess.run(["git", "status"], check=True)\n'
    "subprocess.Popen(cmd, shell=True)\n"
)
SINKS = locate_python_sinks("app.py", SOURCE)
SOURCES = {"app.py": SOURCE}


def _sink(line: int) -> Any:
    return next(sink for sink in SINKS if sink["span"]["startLine"] == line)


def _region(span: Any) -> dict[str, int]:
    return dict(span)


def _finding(
    raw_id: str, rule_id: str, region: dict[str, int], severity: str = "LOW"
) -> dict[str, Any]:
    return {
        "raw_id": raw_id,
        "tool": raw_id.split(":")[0],
        "snapshot_sha256": SNAPSHOT,
        "rule_id": rule_id,
        "reported_path": "app.py",
        "reported_region": region,
        "message": "",
        "raw_result": {"properties": {"issue_severity": severity}},
    }


CALL3 = _region(_sink(3)["span"])
CALL4 = _region(_sink(4)["span"])
CMD4 = _region(_sink(4)["args"][0]["span"])
ELEMENTS3 = [dict(item) for item in _sink(3)["args"][0]["sequence_items"]]


def _argv_evidence(*, constant: list[dict[str, int]], status: str = "completed") -> dict[str, Any]:
    findings = [
        {"rule_id": "x.st-argv-element", "reported_path": "app.py", "reported_region": e}
        for e in ELEMENTS3
    ] + [
        {"rule_id": "x.st-argv-constant-element", "reported_path": "app.py", "reported_region": e}
        for e in constant
    ]
    return {
        "tool": "semgrep",
        "tool_version": "Semgrep CE 1.178.0, evidence rules 0.2",
        "status": status,
        "element_rule": "st-argv-element",
        "constant_rule": "st-argv-constant-element",
        "rules_sha256": "r" * 64,
        "locations": argv_evidence_index(
            findings, element_rule="st-argv-element", constant_rule="st-argv-constant-element"
        ),
    }


def _codeql_evidence(*, still: list[dict[str, Any]], status: str = "completed") -> dict[str, Any]:
    def location(finding: dict[str, Any]) -> Any:
        r = finding["reported_region"]
        return ("app.py", (r["startLine"], r["startColumn"], r["endLine"], r["endColumn"]))

    return {
        "tool": "codeql-safety-evidence",
        "tool_version": "CodeQL 2.27.1, evidence pack 0.2",
        "status": status,
        "baseline_rules": ["py/command-line-injection"],
        "evidence_rule": "st/cwe-78/all",
        "query_sha256": {"queries/cwe78_all.ql": "q" * 64},
        "locations": {
            "baseline": {location(f) for f in FLOW_CODEQL},
            "evidence": {location(f) for f in still},
        },
    }


FLOW_CODEQL = [
    _finding("codeql:0:0", "py/command-line-injection", CMD4),
    # The same flow reported on the whole call: a second reason, mapped to the same candidate.
    _finding("codeql:0:1", "py/command-line-injection", CALL4),
]


def _run(
    findings: list[dict[str, Any]],
    *,
    families: dict[str, str] | None = None,
    complete: bool = True,
    per_candidate: bool = False,
    unanalysed: frozenset[str] | None = None,
    codeql_evidence: dict[str, Any] | None = None,
    argv_evidence: dict[str, Any] | None = None,
) -> dict[int, dict[str, Any]]:
    units = reconcile_findings(findings, SINKS, SOURCES)
    assessments = [
        {
            "unit_id": unit["unit_id"],
            "priority": "P3",
            "finding_evidence": [
                {
                    "raw_id": raw_id,
                    "claim_family": (families or {}).get(
                        raw_id, "flow" if raw_id.startswith("codeql") else "audit"
                    ),
                }
                for raw_id in unit["raw_finding_ids"]
            ],
            "blocker_proof": None,
        }
        for unit in units
    ]
    result = adj.adjudicate(
        units,
        assessments,
        findings,
        complete=complete,
        per_candidate=per_candidate,
        unanalysed_files=unanalysed,
        codeql_evidence=codeql_evidence,
        per_reason=True,
        argv_evidence=argv_evidence,
        argv_proofs=constant_argv_proofs(SINKS, SOURCES),
    )
    lines: dict[str, int] = {}
    for unit in units:
        span = unit["sink_span"]
        assert span is not None
        lines[unit["unit_id"]] = span["startLine"]
    return {lines[a["unit_id"]]: a for a in result}


def _ledger(assessment: dict[str, Any]) -> dict[str, tuple[str, str | None, str | None]]:
    return {
        r["raw_id"]: (r["status"], r["refuted_by"], r["kept_because"])
        for r in assessment["adjudication"]["reasons"]
    }


def test_two_flows_with_only_one_refuted_keep_the_candidate() -> None:
    semgrep_flow = _finding("semgrep:0:0", "dangerous-subprocess-use", CMD4)
    findings = [FLOW_CODEQL[0], semgrep_flow]
    decision = _run(
        findings,
        families={"semgrep:0:0": "flow"},
        codeql_evidence=_codeql_evidence(still=[]),
    )[4]
    assert decision["disposition"] == "review"
    assert decision["adjudication"]["version"] == adj.PER_REASON_ADJUDICATION_VERSION
    assert _ledger(decision) == {
        "codeql:0:0": ("refuted", adj.CODEQL_SAFETY_EVIDENCE, None),
        "semgrep:0:0": ("open", None, adj.NO_EVIDENCE),
    }
    assert decision["adjudication"]["kept_because"] == [adj.NO_EVIDENCE]


def test_two_flows_both_refuted_filter_the_candidate() -> None:
    decision = _run(FLOW_CODEQL, codeql_evidence=_codeql_evidence(still=[]))[4]
    assert decision["disposition"] == "filtered"
    assert decision["adjudication"]["rules"] == [adj.CODEQL_SAFETY_EVIDENCE]
    statuses = {status for status, _, _ in _ledger(decision).values()}
    assert statuses == {"refuted"}
    (record,) = decision["adjudication"]["evidence"]
    assert record["refuted_raw_ids"] == ["codeql:0:0", "codeql:0:1"]


def test_flow_still_reported_by_the_evidence_query_stays_open() -> None:
    decision = _run(FLOW_CODEQL, codeql_evidence=_codeql_evidence(still=[FLOW_CODEQL[1]]))[4]
    assert decision["disposition"] == "review"
    assert _ledger(decision) == {
        "codeql:0:0": ("refuted", adj.CODEQL_SAFETY_EVIDENCE, None),
        "codeql:0:1": ("open", None, adj.FLOW_STILL_REPORTED),
    }


def test_failed_evidence_step_keeps_the_candidate_unchecked() -> None:
    decision = _run(FLOW_CODEQL, codeql_evidence=_codeql_evidence(still=[], status="failed"))[4]
    assert decision["disposition"] == "review"
    assert {s for s, _, _ in _ledger(decision).values()} == {"not_checked"}
    assert decision["adjudication"]["kept_because"] == [adj.EVIDENCE_STEP_FAILED]


def test_constant_argument_list_proven_twice_is_filtered_by_g8() -> None:
    findings = [_finding("bandit:0:0", "B603", CALL3), _finding("bandit:0:1", "B607", CALL3)]
    decision = _run(findings, argv_evidence=_argv_evidence(constant=ELEMENTS3))[3]
    assert decision["disposition"] == "filtered"
    adjudication = decision["adjudication"]
    assert adjudication["rules"] == [adj.CONSTANT_ARGV]
    assert adjudication["assumptions"] == ["A1"]
    assert _ledger(decision) == {
        "bandit:0:0": ("refuted", adj.CONSTANT_ARGV, None),
        "bandit:0:1": ("refuted_under_assumption", adj.CONSTANT_ARGV, None),
    }
    proof, semgrep = adjudication["evidence"]
    assert proof["id"] == "constant_argv_v1" and proof["program"] == '"git"'
    assert semgrep["elements"] == ELEMENTS3


def test_constant_proof_against_an_unrefuted_flow_claim_is_a_contradiction() -> None:
    findings = [_finding("bandit:0:0", "B603", CALL3), _finding("semgrep:0:0", "x", CALL3)]
    decision = _run(
        findings,
        families={"semgrep:0:0": "flow"},
        argv_evidence=_argv_evidence(constant=ELEMENTS3),
    )[3]
    assert decision["disposition"] == "review"
    assert _ledger(decision) == {
        "bandit:0:0": ("refuted", adj.CONSTANT_ARGV, None),
        "semgrep:0:0": ("contradicted", None, adj.CONSTANT_PROOF_CONTRADICTED),
    }


def test_semgrep_missing_an_element_leaves_the_proof_without_a_second_source() -> None:
    findings = [_finding("bandit:0:0", "B603", CALL3)]
    decision = _run(findings, argv_evidence=_argv_evidence(constant=ELEMENTS3[:1]))[3]
    assert decision["disposition"] == "review"
    assert decision["adjudication"]["kept_because"] == [adj.ARGV_NOT_CONFIRMED]


def test_failed_semgrep_evidence_step_keeps_the_argv_reason_unchecked() -> None:
    findings = [_finding("bandit:0:0", "B603", CALL3)]
    decision = _run(findings, argv_evidence=_argv_evidence(constant=ELEMENTS3, status="partial"))[3]
    assert decision["disposition"] == "review"
    assert _ledger(decision)["bandit:0:0"] == ("not_checked", None, adj.EVIDENCE_STEP_FAILED)


def test_wildcard_reason_is_not_answered_by_a_constant_command() -> None:
    findings = [_finding("bandit:0:0", "B603", CALL3), _finding("bandit:0:1", "B609", CALL3)]
    decision = _run(findings, argv_evidence=_argv_evidence(constant=ELEMENTS3))[3]
    assert decision["disposition"] == "review"
    assert _ledger(decision)["bandit:0:1"] == ("open", None, adj.WILDCARD_NOT_REFUTED)


def test_partial_run_lets_g8_act_only_where_every_tool_read_the_file() -> None:
    findings = [_finding("bandit:0:0", "B603", CALL3)]
    evidence = _argv_evidence(constant=ELEMENTS3)
    analysed = _run(
        findings,
        complete=False,
        per_candidate=True,
        unanalysed=frozenset({"other.py"}),
        argv_evidence=evidence,
    )[3]
    assert analysed["disposition"] == "filtered"
    assert analysed["adjudication"]["partial_run"] is True
    assert analysed["adjudication"]["evidence"][-1]["kind"] == "partial_run_scope"
    skipped = _run(
        findings,
        complete=False,
        per_candidate=True,
        unanalysed=frozenset({"app.py"}),
        argv_evidence=evidence,
    )[3]
    assert skipped["adjudication"]["kept_because"] == [adj.FILE_NOT_ANALYSED]
    unknown = _run(findings, complete=False, per_candidate=True, argv_evidence=evidence)[3]
    assert unknown["adjudication"]["kept_because"] == [adj.RUN_INCOMPLETE]


def test_partial_run_leaves_flow_claims_unchecked() -> None:
    decision = _run(
        FLOW_CODEQL,
        complete=False,
        per_candidate=True,
        unanalysed=frozenset(),
        codeql_evidence=_codeql_evidence(still=[]),
    )[4]
    assert decision["disposition"] == "review"
    assert {s for s, _, _ in _ledger(decision).values()} == {"not_checked"}


def test_without_the_mode_the_old_decision_and_version_are_kept() -> None:
    findings = [_finding("bandit:0:0", "B603", CALL3)]
    units = reconcile_findings(findings, SINKS, SOURCES)
    assessments = [
        {
            "unit_id": unit["unit_id"],
            "priority": "P3",
            "finding_evidence": [{"raw_id": "bandit:0:0", "claim_family": "audit"}],
            "blocker_proof": None,
        }
        for unit in units
    ]
    (decision,) = adj.adjudicate(units, assessments, findings, complete=True)
    assert decision["adjudication"]["version"] == adj.ADJUDICATION_VERSION
    assert "reasons" not in decision["adjudication"]
