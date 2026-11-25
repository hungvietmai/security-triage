"""Rule G9: a command built from constants, proven by the project and confirmed by a second engine.

The project's proof (`const_origin.py`) is one source. G9 refutes the pattern reasons at a call only
when the second source (Joern's own reading of the same call) confirms it; a missing, failed or
disagreeing second source keeps the candidate, a flow claim contradicts the proof, and a wildcard
reason is never answered by a constant command. Without the new arguments nothing changes.
"""

from typing import Any

from app.triage import adjudicate as adj
from app.triage.const_origin import constant_origin_proofs
from app.triage.reconcile import reconcile_findings
from app.triage.sinks_python import locate_python_sinks

SNAPSHOT = "s" * 64
SOURCE = (
    "import os\n"
    "import subprocess\n"
    "\n"
    'subprocess.check_output("hostname")\n'
    "def f(cmd):\n"
    "    os.system(cmd)\n"
    "def g():\n"
    '    script = "install.sh"\n'
    '    os.system("rm -f %s" % script)\n'
)
SINKS = locate_python_sinks("app.py", SOURCE)
SOURCES = {"app.py": SOURCE}
HOSTNAME, PARAMETER, SCRIPT = 4, 6, 9


def _call(line: int) -> dict[str, int]:
    span: Any = next(sink for sink in SINKS if sink["span"]["startLine"] == line)["span"]
    return dict(span)


def _finding(raw_id: str, rule_id: str, line: int, severity: str = "LOW") -> dict[str, Any]:
    return {
        "raw_id": raw_id,
        "tool": raw_id.split(":")[0],
        "snapshot_sha256": SNAPSHOT,
        "rule_id": rule_id,
        "reported_path": "app.py",
        "reported_region": _call(line),
        "message": "",
        "raw_result": {"properties": {"issue_severity": severity}},
    }


BANDIT = [
    _finding("bandit:0:0", "B603", HOSTNAME),
    _finding("bandit:0:1", "B607", HOSTNAME),
    _finding("bandit:0:2", "B605", PARAMETER, "HIGH"),
    _finding("bandit:0:3", "B605", SCRIPT, "HIGH"),
]


def _joern(*lines: int, status: str = "completed") -> dict[str, Any]:
    kinds = {sink["span"]["startLine"]: sink["sink_kind"] for sink in SINKS}
    return {
        "tool": "joern",
        "tool_version": "Joern v4.0.690, confirm script 0.1",
        "status": status,
        "script_sha256": "j" * 64,
        "confirmed": {("app.py", line, kinds[line]) for line in lines},
    }


def _run(
    findings: list[dict[str, Any]],
    *,
    origin_evidence: dict[str, Any] | None,
    with_proofs: bool = True,
    complete: bool = True,
    unanalysed: frozenset[str] | None = None,
) -> dict[int, dict[str, Any]]:
    units = reconcile_findings(findings, SINKS, SOURCES)
    assessments = [
        {
            "unit_id": unit["unit_id"],
            "priority": "P3",
            "finding_evidence": [
                {
                    "raw_id": raw_id,
                    "claim_family": "flow" if raw_id.startswith("codeql") else "audit",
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
        per_candidate=unanalysed is not None,
        unanalysed_files=unanalysed,
        per_reason=True,
        origin_evidence=origin_evidence,
        origin_proofs=constant_origin_proofs(SINKS, SOURCES) if with_proofs else None,
    )
    lines: dict[str, int] = {}
    for unit in units:
        span = unit["sink_span"]
        assert span is not None
        lines[unit["unit_id"]] = span["startLine"]
    return {lines[a["unit_id"]]: a for a in result}


def _statuses(assessment: dict[str, Any]) -> dict[str, str]:
    return {r["rule_id"]: r["status"] for r in assessment["adjudication"]["reasons"]}


def test_a_proven_and_confirmed_literal_command_is_filtered_under_a1() -> None:
    hostname = _run(BANDIT, origin_evidence=_joern(HOSTNAME, SCRIPT))[HOSTNAME]
    record = hostname["adjudication"]
    assert hostname["disposition"] == "filtered"
    assert record["rules"] == ["G9_CONSTANT_ORIGIN"]
    assert record["version"] == "adjudicate-v0.8-constant-origin"
    assert _statuses(hostname) == {"B603": "refuted", "B607": "refuted_under_assumption"}
    assert record["assumptions"] == ["A1"]
    assert [e["tool"] for e in record["evidence"]] == ["security-triage", "joern"]
    assert record["evidence"][0]["id"] == "const-origin-v1"
    assert record["evidence"][1]["script_sha256"] == "j" * 64


def test_a_proof_through_a_name_needs_no_assumption_without_b607() -> None:
    script = _run(BANDIT, origin_evidence=_joern(HOSTNAME, SCRIPT))[SCRIPT]
    assert script["disposition"] == "filtered"
    assert _statuses(script) == {"B605": "refuted"}
    assert "assumptions" not in script["adjudication"]
    assert script["adjudication"]["evidence"][0]["names"] == {"script": 8}


def test_a_proof_the_second_source_does_not_confirm_is_kept() -> None:
    result = _run(BANDIT, origin_evidence=_joern(SCRIPT))
    hostname = result[HOSTNAME]["adjudication"]
    assert result[HOSTNAME]["disposition"] == "review"
    assert hostname["kept_because"] == ["constant_origin_not_confirmed_by_second_source"]
    assert set(_statuses(result[HOSTNAME]).values()) == {"open"}
    assert hostname["examined"]["constant_origin"] == "proven"
    assert result[SCRIPT]["disposition"] == "filtered"


def test_a_failed_second_source_keeps_every_proven_candidate() -> None:
    result = _run(BANDIT, origin_evidence=_joern(HOSTNAME, SCRIPT, status="failed"))
    for line in (HOSTNAME, SCRIPT):
        assert result[line]["disposition"] == "review"
        assert result[line]["adjudication"]["kept_because"] == ["evidence_step_failed"]
        assert set(_statuses(result[line]).values()) == {"not_checked"}


def test_without_a_second_source_the_proof_alone_filters_nothing() -> None:
    result = _run(BANDIT, origin_evidence=None)
    assert {a["disposition"] for a in result.values()} == {"review"}
    assert result[HOSTNAME]["adjudication"]["examined"]["constant_origin"] == "proven"


def test_a_command_from_a_parameter_is_kept_and_says_why() -> None:
    parameter = _run(BANDIT, origin_evidence=_joern(HOSTNAME, PARAMETER, SCRIPT))[PARAMETER]
    assert parameter["disposition"] == "review"
    assert parameter["adjudication"]["examined"]["constant_origin"] == "parameter"
    assert parameter["adjudication"]["kept_because"] == ["no_refuting_evidence"]


def test_a_flow_claim_contradicts_the_proof() -> None:
    flow = _finding("codeql:0:0", "py/command-line-injection", SCRIPT)
    script = _run([*BANDIT, flow], origin_evidence=_joern(HOSTNAME, SCRIPT))[SCRIPT]
    assert script["disposition"] == "review"
    statuses = _statuses(script)
    assert statuses["py/command-line-injection"] == "contradicted"
    assert "constant_proof_contradicted_by_flow_claim" in script["adjudication"]["kept_because"]


def test_a_wildcard_reason_is_not_answered_by_a_constant_command() -> None:
    wildcard = _finding("bandit:0:9", "B609", SCRIPT, "HIGH")
    script = _run([*BANDIT, wildcard], origin_evidence=_joern(HOSTNAME, SCRIPT))[SCRIPT]
    assert script["disposition"] == "review"
    assert _statuses(script)["B609"] == "open"


def test_a_file_a_partial_run_did_not_analyse_is_not_filtered() -> None:
    result = _run(
        BANDIT,
        origin_evidence=_joern(HOSTNAME, SCRIPT),
        complete=False,
        unanalysed=frozenset({"app.py"}),
    )
    assert {a["disposition"] for a in result.values()} == {"review"}
    assert set(_statuses(result[HOSTNAME]).values()) == {"not_checked"}
    assert result[HOSTNAME]["adjudication"]["kept_because"] == [
        "candidate_file_not_analysed_by_every_tool"
    ]


def test_a_partial_run_that_names_no_skipped_file_keeps_everything() -> None:
    # Which files a tool skipped is unknown, so no file counts as read by every tool.
    result = _run(BANDIT, origin_evidence=_joern(HOSTNAME, SCRIPT), complete=False)
    assert {a["disposition"] for a in result.values()} == {"review"}
    for line in (HOSTNAME, SCRIPT):
        assert result[line]["adjudication"]["kept_because"] == ["run_incomplete"]
        assert set(_statuses(result[line]).values()) == {"not_checked"}


def test_on_a_partial_run_g9_acts_only_on_a_file_every_tool_read() -> None:
    # Another file was skipped; this one was read by every tool, so G9 may act, as G2 and G8 do.
    skipped = frozenset({"other.py"})
    confirmed = _joern(HOSTNAME, SCRIPT)
    hostname = _run(BANDIT, origin_evidence=confirmed, complete=False, unanalysed=skipped)[HOSTNAME]
    record = hostname["adjudication"]
    assert hostname["disposition"] == "filtered"
    assert record["rules"] == ["G9_CONSTANT_ORIGIN"]
    assert record["partial_run"] is True
    assert record["evidence"][-1]["kind"] == "partial_run_scope"
    assert record["evidence"][-1]["unanalysed_files"] == ["other.py"]
    # A flow claim cannot be checked on a partial run: it is neither refuted nor ignored.
    flow = _finding("codeql:0:0", "py/command-line-injection", SCRIPT)
    script = _run([*BANDIT, flow], origin_evidence=confirmed, complete=False, unanalysed=skipped)[
        SCRIPT
    ]
    assert script["disposition"] == "review"
    assert _statuses(script)["py/command-line-injection"] == "not_checked"


def test_without_the_new_arguments_the_ledger_is_the_one_of_v07() -> None:
    result = _run(BANDIT, origin_evidence=None, with_proofs=False)
    for assessment in result.values():
        record = assessment["adjudication"]
        assert record["version"] == "adjudicate-v0.7-per-reason"
        assert "constant_origin" not in record["examined"]
        assert assessment["disposition"] == "review"
