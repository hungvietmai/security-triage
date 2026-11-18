"""Filter rule G5: CodeQL proves a JavaScript shell command built from constants and numbers only.

Every source here is synthetic test data. Locator results are written as the Semgrep JSON the
worker reads; reconciliation, candidate grouping and adjudication are the real code.
"""

import json
from typing import Any

import pytest

from app.triage import adjudicate as adj
from app.triage.reconcile import reconcile_findings
from app.triage.sinks_javascript import parse_javascript_sink_output

SNAPSHOT = "s" * 64
PATH = "index.js"
# Line 3: a command built from a constant and a number. Line 4: a constant command.
# Line 5: a command built from a parameter. Line 6: a spawn call. Line 7: a call nested in another.
SOURCE = """\
const cp = require('child_process');
function run(name, file) {
  cp.exec('kill ' + process.pid);
  cp.exec('ls -l');
  cp.exec('rm ' + name);
  cp.spawn('tar', ['-xf', file]);
  wrap(cp.exec(inner));
}
"""
CALLS = {
    3: "cp.exec('kill ' + process.pid)",
    4: "cp.exec('ls -l')",
    5: "cp.exec('rm ' + name)",
    6: "cp.spawn('tar', ['-xf', file])",
    7: "cp.exec(inner)",
}
CONTROL, EVIDENCE = "st/cwe-78-js/shell-call", "st/cwe-78-js/constant-or-numeric"


def _position(offset: int) -> dict[str, int]:
    before = SOURCE[:offset]
    return {
        "line": before.count("\n") + 1,
        "col": len(before.rsplit("\n", 1)[-1]) + 1,
        "offset": offset,
    }


def _span(text: str) -> dict[str, int]:
    start = _position(SOURCE.index(text))
    end = _position(SOURCE.index(text) + len(text))
    return {
        "startLine": start["line"],
        "startColumn": start["col"],
        "endLine": end["line"],
        "endColumn": end["col"],
    }


def _sinks() -> Any:
    results = [
        {
            "check_id": "rules.sink-locator-v1-child-process-namespace",
            "path": PATH,
            "start": _position(SOURCE.index(text)),
            "end": _position(SOURCE.index(text) + len(text)),
        }
        for text in CALLS.values()
    ]
    return parse_javascript_sink_output(json.dumps({"results": results}), {PATH: SOURCE})


def _finding(raw_id: str, rule_id: str, region: dict[str, int]) -> dict[str, Any]:
    return {
        "raw_id": raw_id,
        "tool": raw_id.split(":")[0],
        "snapshot_sha256": SNAPSHOT,
        "rule_id": rule_id,
        "reported_path": PATH,
        "reported_region": dict(region),
        "message": "",
        "raw_result": {},
    }


def _eslint(line: int) -> dict[str, Any]:
    return _finding(f"eslint:{line}", "security/detect-child-process", _span(CALLS[line]))


def _construction(
    examined: tuple[int, ...] = (3, 4, 5, 7),
    proven: tuple[int, ...] = (3, 4),
    *,
    status: str = "completed",
    spans: dict[int, str] | None = None,
) -> dict[str, Any]:
    """Construction evidence as the scan analysis builds it from the pack's two queries."""
    text = {**CALLS, **(spans or {})}
    alerts = [
        _finding(f"codeql-evidence:c{line}", CONTROL, _span(text[line])) for line in examined
    ] + [_finding(f"codeql-evidence:e{line}", EVIDENCE, _span(text[line])) for line in proven]
    return {
        "tool": "codeql-construction-evidence",
        "tool_version": "CodeQL 2.27.1, evidence pack js-0.1",
        "status": status,
        "control_rule": CONTROL,
        "evidence_rule": EVIDENCE,
        "query_sha256": {"queries/constant_or_numeric_command.ql": "b" * 64},
        "locations": adj.construction_evidence_index(
            alerts, control_rule=CONTROL, evidence_rule=EVIDENCE
        ),
    }


def _constant(*lines: int) -> dict[str, Any]:
    found = [
        _finding(f"semgrep-evidence:{line}", "rules.st-js-constant-command", _span(CALLS[line]))
        for line in lines
    ]
    return {
        "tool": "semgrep",
        "tool_version": "Semgrep CE test, evidence rules js-0.1",
        "status": "completed",
        "evidence_rule": "st-js-constant-command",
        "rules_sha256": "0" * 64,
        "locations": adj.constant_evidence_index(found, rule="st-js-constant-command"),
    }


def _run(
    findings: list[dict[str, Any]],
    *,
    construction: dict[str, Any] | None = None,
    constant: dict[str, Any] | None = None,
    complete: bool = True,
    families: dict[str, str] | None = None,
) -> dict[int | None, dict[str, Any]]:
    """Reconcile and adjudicate; the result is keyed by the start line of the candidate's call."""
    units = reconcile_findings(findings, _sinks(), {PATH: SOURCE})
    assessments = [
        {
            "unit_id": unit["unit_id"],
            "priority": "P3",
            "finding_evidence": [
                {"raw_id": raw_id, "claim_family": (families or {}).get(raw_id, "audit")}
                for raw_id in unit["raw_finding_ids"]
            ],
            "blocker_proof": None,
        }
        for unit in units
    ]
    decided = adj.adjudicate(
        units,
        assessments,
        findings,
        complete=complete,
        constant_evidence=constant,
        construction_evidence=construction,
    )
    lines: dict[str, int | None] = {
        unit["unit_id"]: unit["sink_span"]["startLine"] if unit["sink_span"] else None
        for unit in units
    }
    return {lines[item["unit_id"]]: item for item in decided}


def test_a_pattern_alert_on_a_command_of_constants_and_numbers_is_filtered_with_its_proof():
    decided = _run([_eslint(3), _eslint(5)], construction=_construction())
    filtered = decided[3]
    assert filtered["disposition"] == "filtered"
    record = filtered["adjudication"]
    assert (record["rule"], record["version"]) == (
        adj.JS_CONSTANT_OR_NUMERIC_COMMAND,
        "adjudicate-v0.4",
    )
    (evidence,) = record["evidence"]
    assert evidence["kind"] == "command_built_from_constants_and_numbers"
    assert evidence["call"] == {"path": PATH, **_span(CALLS[3])}
    assert (evidence["control_rule"], evidence["evidence_rule"]) == (CONTROL, EVIDENCE)
    assert evidence["query_sha256"] == {"queries/constant_or_numeric_command.ql": "b" * 64}
    assert EVIDENCE in record["reason"]
    # The call built from a parameter is examined but not proven: it stays, with that reason.
    assert decided[5]["disposition"] == "review"
    assert decided[5]["adjudication"]["kept_because"] == [adj.COMMAND_NOT_PROVEN]
    assert decided[5]["adjudication"]["version"] == "adjudicate-v0.4"


@pytest.mark.parametrize(
    ("line", "extra", "options", "kept_because"),
    [
        # Proven, but CodeQL's own query reports a flow to the call: the conflict is kept.
        (3, ("codeql", "js/command-line-injection"), {}, [adj.PROOF_CONTRADICTED]),
        # A Semgrep rule of the flow family counts as a flow claim as well.
        (3, ("semgrep", "detect-child-process"), {"flow": True}, [adj.PROOF_CONTRADICTED]),
        # The evidence step did not complete.
        (3, None, {"status": "partial"}, [adj.EVIDENCE_STEP_FAILED]),
        (3, None, {"status": "failed"}, [adj.EVIDENCE_STEP_FAILED]),
        # A scanner of the run was partial or failed.
        (3, None, {"complete": False}, [adj.RUN_INCOMPLETE]),
        # The control query did not examine this call: nothing to compare with.
        (3, None, {"examined": (4, 5)}, [adj.CALL_NOT_EXAMINED]),
        # Examined, not proven.
        (3, None, {"proven": (4,)}, [adj.COMMAND_NOT_PROVEN]),
        # spawn takes arguments: G5 does not apply to it at all.
        (6, None, {}, [adj.NO_EVIDENCE]),
    ],
)
def test_construction_evidence_never_filters_without_every_condition(
    line: int, extra: tuple[str, str] | None, options: dict[str, Any], kept_because: list[str]
):
    findings = [_eslint(line)]
    families = {}
    if extra is not None:
        tool, rule = extra
        findings.append(_finding(f"{tool}:{line}", rule, _span(CALLS[line])))
        if options.get("flow"):
            families[f"{tool}:{line}"] = "flow"
    construction = _construction(
        examined=options.get("examined", (3, 4, 5, 7)),
        proven=options.get("proven", (3, 4)),
        status=options.get("status", "completed"),
    )
    decided = _run(
        findings,
        construction=construction,
        complete=options.get("complete", True),
        families=families,
    )
    assert decided[line]["disposition"] == "review"
    assert decided[line]["adjudication"]["kept_because"] == kept_because


@pytest.mark.parametrize(
    ("claim_family", "disposition", "kept_because"),
    [
        # ESLint's detect-child-process matches a non-literal first argument: a pattern claim.
        ("audit", "filtered", []),
        # Semgrep's detect-child-process is a taint rule: it claims a data flow to the command.
        ("flow", "review", [adj.PROOF_CONTRADICTED]),
        # A rule the claims mapping does not know: what it claims is not known.
        ("classification_unresolved", "review", [adj.CLAIM_UNRESOLVED]),
    ],
)
def test_a_proof_is_applied_only_against_alerts_known_to_match_a_pattern(
    claim_family: str, disposition: str, kept_because: list[str]
):
    findings = [_eslint(3), _finding("semgrep:3", "detect-child-process", _span(CALLS[3]))]
    families = {"eslint:3": "audit", "semgrep:3": claim_family}
    decided = _run(findings, construction=_construction(), families=families)
    assert decided[3]["disposition"] == disposition
    assert decided[3]["adjudication"]["kept_because"] == kept_because


def test_an_alert_without_any_claim_record_leaves_the_conflict_open():
    # No assessment names a claim for this alert: it is treated as unresolved, never as a pattern.
    findings = [_eslint(3), _finding("semgrep:3", "detect-child-process", _span(CALLS[3]))]
    units = reconcile_findings(findings, _sinks(), {PATH: SOURCE})
    assessments = [
        {
            "unit_id": unit["unit_id"],
            "priority": "P3",
            "finding_evidence": [
                {"raw_id": raw_id, "claim_family": "audit"}
                for raw_id in unit["raw_finding_ids"]
                if raw_id == "eslint:3"
            ],
            "blocker_proof": None,
        }
        for unit in units
    ]
    decided = adj.adjudicate(
        units, assessments, findings, complete=True, construction_evidence=_construction()
    )
    assert {item["disposition"] for item in decided} == {"review"}
    assert {tuple(item["adjudication"]["kept_because"]) for item in decided} == {
        (adj.CLAIM_UNRESOLVED,)
    }


def test_a_proof_about_the_call_around_it_does_not_filter_the_inner_call():
    # Both queries reported the outer wrap(...) call, not the exec call inside it.
    outer = {7: "wrap(cp.exec(inner))"}
    construction = _construction(examined=(7,), proven=(7,), spans=outer)
    decided = _run([_eslint(7)], construction=construction)
    assert decided[7]["disposition"] == "review"
    assert decided[7]["adjudication"]["kept_because"] == [adj.CALL_NOT_EXAMINED]


def test_an_alert_matched_to_no_call_is_not_judged_by_the_construction_rule():
    # ESLint reports the require line, as it does in the development data: no call there.
    stray = _finding("eslint:x", "security/detect-child-process", _span("require('child_process')"))
    decided = _run([stray], construction=_construction())
    (only,) = decided.values()
    assert only["candidate"]["basis"] == "unmatched_location"
    assert only["disposition"] == "review"
    assert only["adjudication"]["kept_because"] == [adj.NO_EVIDENCE]


def test_both_javascript_rules_are_recorded_when_both_prove_a_constant_command():
    decided = _run([_eslint(4)], construction=_construction(), constant=_constant(4))
    record = decided[4]["adjudication"]
    assert record["rules"] == [adj.JS_CONSTANT_COMMAND, adj.JS_CONSTANT_OR_NUMERIC_COMMAND]
    assert "Quy tắc khác cũng thỏa: G5_JS_CONSTANT_OR_NUMERIC_COMMAND." in record["reason"]


def test_without_construction_evidence_every_decision_is_exactly_the_v0_3_one():
    findings = [_eslint(line) for line in (3, 4, 5, 6)] + [
        _finding("codeql:5", "js/command-line-injection", _span(CALLS[5]))
    ]
    with_none = _run(findings, constant=_constant(4), construction=None)
    # Older callers do not pass the keyword at all; the result is the same.
    units = reconcile_findings(findings, _sinks(), {PATH: SOURCE})
    assessments = [
        {
            "unit_id": unit["unit_id"],
            "priority": "P3",
            "finding_evidence": [
                {"raw_id": raw_id, "claim_family": "audit"} for raw_id in unit["raw_finding_ids"]
            ],
            "blocker_proof": None,
        }
        for unit in units
    ]
    omitted = adj.adjudicate(
        units, assessments, findings, complete=True, constant_evidence=_constant(4)
    )
    assert sorted(item["disposition"] for item in omitted) == sorted(
        item["disposition"] for item in with_none.values()
    )
    assert {item["adjudication"]["reason"] for item in omitted} == {
        item["adjudication"]["reason"] for item in with_none.values()
    }
    assert {line: item["adjudication"]["version"] for line, item in with_none.items()} == {
        line: "adjudicate-v0.3" for line in with_none
    }
    assert with_none[4]["adjudication"]["rules"] == [adj.JS_CONSTANT_COMMAND]
    assert with_none[3]["adjudication"]["kept_because"] == [adj.NO_EVIDENCE]


def test_removing_the_new_rule_from_a_v0_4_decision_gives_the_v0_3_disposition():
    # The "current" column of the measurement is read off the v0.4 run this way.
    findings = [_eslint(line) for line in (3, 4, 5, 6, 7)] + [
        _finding("codeql:5", "js/command-line-injection", _span(CALLS[5]))
    ]
    v03 = _run(findings, constant=_constant(4))
    v04 = _run(findings, constant=_constant(4), construction=_construction())
    assert set(v03) == set(v04)
    for line, item in v04.items():
        rules = item["adjudication"]["rules"]
        without_new = [r for r in rules if r != adj.JS_CONSTANT_OR_NUMERIC_COMMAND]
        assert without_new == v03[line]["adjudication"]["rules"]
        assert ("filtered" if without_new else "review") == v03[line]["disposition"]
        assert item["priority"] == v03[line]["priority"]
        assert item["candidate"] == v03[line]["candidate"]
