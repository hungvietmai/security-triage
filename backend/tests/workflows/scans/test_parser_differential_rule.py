"""Rule G7 (multi-cwe-v0.10): the CWE-1471 JavaScript member and its cross-check.

Tools are scripted at their boundary as in test_path_evidence_rule; the pass of the new member
(`codeql-parser-differential`) is scripted here with the messages the project's query wrote on
Hono before and after the fix of GHSA-4h7h-rv7c-7m2v (tests/triage/fixtures). Everything between
the tools' output and the API is the real code.

What must hold:
- multi-cwe-v0.10 is multi-cwe-v0.9 plus one member, which runs the project's pinned query on the
  shared database within the time limits;
- a gate is kept with the two steps and a witness when the cross-check finds a value the gate does
  not recognise while a reader accepts it, and filtered only when every probe agrees;
- each unit is judged on its own result: evidence never moves from one gate to another;
- an unfinished pass, a message without a pair and a condition the evaluator does not model keep
  the gate;
- every other family, CWE-22 for Python and JavaScript included, is that of multi-cwe-v0.9;
- a filtered alert stays in the database and in the exported SARIF, with the rule and evidence.
"""

import dataclasses
import json
import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.scans.models import ToolRun
from app.scanners.profile import CompositeProfile, DetectionProfile, load_member_profile
from app.triage.adjudicate import RUN_INCOMPLETE
from app.triage.parser_differential import (
    CROSSCHECK_ADJUDICATION_VERSION,
    DISAGREE,
    FILTERED_DECISION,
    NOT_A_PAIR,
    UNDETERMINED,
)
from app.workers.celery_app import celery_app
from app.workflows.scans import task as scan_task
from app.workflows.scans.families import CompositeResult
from tests.workflows.scans.test_families import STEP
from tests.workflows.scans.test_path_evidence_rule import EvidenceTools
from tests.workflows.scans.test_path_traversal_js_family import OLD, _family, _in_units_once
from tests.workflows.scans.test_path_traversal_languages import (
    FAMILY as CWE_22,
)
from tests.workflows.scans.test_path_traversal_languages import (
    INPUTS,
    _compose,
    _cwe_22,
    _scan,
    _shown,
)
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401
from tests.workflows.scans.test_xss_family import _js, _load

PROFILE = "multi-cwe-v0.10"
BASELINE = "multi-cwe-v0.9"
MEMBER = "parser-differential-js-v0.1"
FAMILY = "parser-differential"
PASS = "codeql-parser-differential"
PACK = "rules/codeql/parser-differential-js-v0.1"
RULE = "G7_JS_CONTENT_TYPE_AGREEMENT"
PAIR_RULE = "st/cwe-1471-js/interpretation-pair"
MESSAGES = json.loads(
    (
        Path(__file__).parents[2] / "triage" / "fixtures" / "hono-interpretation-pairs.json"
    ).read_text(encoding="utf-8")
)["messages"]
GATES = {
    "csrf": {"startLine": 20, "startColumn": 5, "endLine": 23, "endColumn": 6},
    "validator": {"startLine": 10, "startColumn": 9, "endLine": 11, "endColumn": 80},
}
UNMODELLED = MESSAGES["pre-validator"].replace('" "i" (ct)) (test', '" "g" (ct)) (test', 1)


@dataclasses.dataclass
class PairTools(EvidenceTools):
    """The tools of multi-cwe-v0.9 plus the pass of parser-differential-js-v0.1.

    `snapshot` picks the Hono messages; `messages` replaces the message of a gate; `pair_mode` is
    "completed", "partial" or "failed" (raises before any SARIF).
    """

    snapshot: str = "pre"
    messages: dict[str, str] = dataclasses.field(default_factory=dict)
    pair_mode: str = "completed"
    pair_calls: int = 0

    def analyze(self, **kwargs: Any) -> tuple[Any, list[Any], bool]:
        name = kwargs["name"]
        if name != PASS:
            return super().analyze(**kwargs)
        self.pair_calls += 1
        assert kwargs["query_pack"].as_posix().endswith(PACK)
        member = load_member_profile(get_settings().triage_root, f"profiles/{MEMBER}/profile.json")
        config = member.configs["javascript"]
        assert list(kwargs["queries"]) == ["queries/interpretation_pairs.ql"]
        assert kwargs["expected_query_sha256"] == config["codeql_query_sha256"]
        assert kwargs["timeout_seconds"] == 180
        if self.pair_mode == "failed":
            raise RuntimeError("Scanner produced no SARIF output")
        results = []
        for index, gate in enumerate(sorted(GATES)):
            finding = _js(f"{name}:0:{index}", name, PAIR_RULE, GATES[gate], ["cwe-1471"])
            finding["message"] = self.messages.get(gate, MESSAGES[f"{self.snapshot}-{gate}"])
            results.append(finding)
        (kwargs["output"] / f"{name}.sarif").write_text('{"runs": []}\n', encoding="utf-8")
        status = "partial" if self.pair_mode == "partial" else "completed"
        record = {**STEP, "status": status, "seconds": 1.0, "raw_findings": len(results)}
        return record, results, status == "completed"


def _gates(result: CompositeResult) -> dict[str, dict[str, Any]]:
    """Each gate's unit and assessment."""
    part = _family(result, FAMILY)
    decided = {a["unit_id"]: a for a in part.assessments}
    out = {}
    for unit in part.units:
        line = unit["reported_region"]["startLine"]
        gate = next(name for name, region in GATES.items() if region["startLine"] == line)
        out[gate] = {"unit": unit, "assessment": decided[unit["unit_id"]]}
    return out


def _kept_because(entry: dict[str, Any]) -> list[str]:
    return list(entry["assessment"]["adjudication"]["kept_because"])


def _same_as_v0_9(tmp_path: Path, ours: CompositeResult) -> None:
    """Every family but the new one is what multi-cwe-v0.9 produces with the same tools."""
    baseline = _compose(tmp_path / "baseline", PairTools(), "javascript", BASELINE)
    for name in [*OLD["javascript"], CWE_22]:
        a, b = _family(ours, name), _family(baseline, name)
        assert (a.status, a.units, a.assessments, a.raw_finding_ids) == (
            b.status,
            b.units,
            b.assessments,
            b.raw_finding_ids,
        )
    new = {f["raw_id"] for f in ours.findings if f["raw_id"].startswith(f"{PASS}:")}
    assert [f for f in ours.findings if f["raw_id"] not in new] == baseline.findings
    assert _in_units_once(ours)


# --- Profiles ---------------------------------------------------------------------------------


def test_v0_10_is_v0_9_plus_the_parser_differential_member():
    ours, baseline = _load(PROFILE), _load(BASELINE)
    assert isinstance(ours, CompositeProfile) and isinstance(baseline, CompositeProfile)
    assert ours.composition == baseline.composition
    assert [(f, m.profile_id, m.manifest_sha256) for f, m in ours.members[:-1]] == [
        (f, m.profile_id, m.manifest_sha256) for f, m in baseline.members
    ]
    family, member = ours.members[-1]
    assert (family, member.profile_id) == (FAMILY, MEMBER)
    assert isinstance(member, DetectionProfile) and member.evidence is None
    assert member.crosscheck is not None
    assert (member.crosscheck.rule, member.crosscheck.pair_rule) == (RULE, PAIR_RULE)
    assert member.rules == {"javascript": {PAIR_RULE: ["CWE-1471"]}}
    assert member.configs["javascript"]["codeql_query_pack"] == PACK and len(PASS) <= 32
    worst = scan_task.worst_case_seconds(ours)
    assert worst == scan_task.worst_case_seconds(baseline) + 180
    assert worst < scan_task.SOFT_TIME_LIMIT < scan_task.TIME_LIMIT
    assert scan_task.TIME_LIMIT < celery_app.conf.broker_transport_options["visibility_timeout"]


# --- The rule on one JavaScript run -----------------------------------------------------------


def test_before_the_fix_the_validator_is_kept_with_its_witness_and_csrf_filtered(tmp_path):
    tools = PairTools(snapshot="pre")
    ours = _compose(tmp_path / "ours", tools, "javascript", PROFILE)
    gates = _gates(ours)
    validator, csrf = gates["validator"]["assessment"], gates["csrf"]["assessment"]
    assert (validator["disposition"], _kept_because(gates["validator"])) == ("review", [DISAGREE])
    checked = validator["adjudication"]["examined"]["crosscheck"]
    assert checked["outcome"] == "inconsistent" and {"A1", "A2"} <= set(checked["classes"])
    assert "src/utils/body.ts:111" in checked["readers"]
    assert "lớp A1" in validator["reason"] and "index.js:10" in validator["reason"]
    assert validator["adjudication"]["version"] == CROSSCHECK_ADJUDICATION_VERSION
    assert (csrf["disposition"], csrf["decision_id"], csrf["adjudication"]["rule"]) == (
        "filtered",
        FILTERED_DECISION,
        RULE,
    )
    (evidence,) = csrf["adjudication"]["evidence"]
    assert evidence["kind"] == "interpretations_agree" and evidence["pass"] == PASS
    assert evidence["probes_evaluated"] == 88 and len(evidence["readers"]) == 3
    assert evidence["refuted_raw_ids"] == gates["csrf"]["unit"]["raw_finding_ids"]
    assert tools.pair_calls == 1
    _same_as_v0_9(tmp_path, ours)


def test_after_the_fix_only_classes_outside_the_advisory_remain(tmp_path):
    ours = _compose(tmp_path, PairTools(snapshot="post"), "javascript", PROFILE)
    gates = _gates(ours)
    checked = gates["validator"]["assessment"]["adjudication"]["examined"]["crosscheck"]
    assert _kept_because(gates["validator"]) == [DISAGREE]
    assert not {"A0", "A1", "A2"} & set(checked["classes"])
    assert gates["csrf"]["assessment"]["disposition"] == "filtered"


def test_each_gate_is_judged_on_its_own_result(tmp_path):
    # The two messages trade places: the decisions follow the message, not the place.
    swapped = PairTools(
        messages={"csrf": MESSAGES["pre-validator"], "validator": MESSAGES["pre-csrf"]}
    )
    gates = _gates(_compose(tmp_path, swapped, "javascript", PROFILE))
    assert gates["validator"]["assessment"]["disposition"] == "filtered"
    assert _kept_because(gates["csrf"]) == [DISAGREE]
    for name, entry in gates.items():
        examined = entry["assessment"]["adjudication"]["examined"]
        assert examined["pair_raw_ids"] == entry["unit"]["raw_finding_ids"]
        assert examined["gate"] == f"index.js:{GATES[name]['startLine']}"


@pytest.mark.parametrize(
    ("message", "reason"),
    [("This gate has no evidence.", NOT_A_PAIR), (UNMODELLED, UNDETERMINED)],
)
def test_a_gate_without_a_readable_pair_or_with_an_unmodelled_condition_is_kept(
    tmp_path, message, reason
):
    gates = _gates(_compose(tmp_path, PairTools(messages={"csrf": message}), "javascript", PROFILE))
    assert _kept_because(gates["csrf"]) == [reason]
    assert gates["csrf"]["assessment"]["disposition"] == "review"


def test_an_unfinished_pass_filters_nothing(tmp_path):
    ours = _compose(tmp_path, PairTools(pair_mode="partial"), "javascript", PROFILE)
    assert {g: _kept_because(e) for g, e in _gates(ours).items()} == {
        "csrf": [RUN_INCOMPLETE],
        "validator": [RUN_INCOMPLETE],
    }
    failed = _compose(tmp_path / "failed", PairTools(pair_mode="failed"), "javascript", PROFILE)
    part = _family(failed, FAMILY)
    assert part.status == "failed" and not any(
        a["disposition"] == "filtered" for a in part.assessments
    )
    _same_as_v0_9(tmp_path / "f", failed)


def test_the_python_run_has_no_parser_differential_pass(tmp_path):
    tools = PairTools()
    ours = _compose(tmp_path / "ours", tools, "python", PROFILE)
    baseline = _compose(tmp_path / "baseline", PairTools(), "python", BASELINE)
    assert tools.pair_calls == 0 and PASS not in ours.steps
    assert ours.findings == baseline.findings
    for name in [n for n in (f.family for f in baseline.families)]:
        a, b = _family(ours, name), _family(baseline, name)
        assert (a.status, a.units, a.assessments) == (b.status, b.units, b.assessments)


# --- Through the API ---------------------------------------------------------------------------


def test_v0_10_through_the_api_the_report_and_the_sarif_export(client, engine):
    scan_id, status = _scan(engine, PairTools(), INPUTS["mixed"], PROFILE)
    baseline, _ = _scan(engine, PairTools(), INPUTS["mixed"], BASELINE)
    assert status == "completed"
    scan = client.get(f"/api/v1/scans/{scan_id}").json()
    old = client.get(f"/api/v1/scans/{baseline}").json()
    (family,) = [f for f in scan["families"] if f["family"] == FAMILY]
    assert (family["cwe"], family["units"], family["filtered"]) == ("CWE-1471", 2, 1)
    for other in (f for f in scan["families"] if f["family"] != FAMILY):
        assert other == next(f for f in old["families"] if f["family"] == other["family"])
    report = client.get(f"/api/v1/scans/{scan_id}/report").json()
    row = next(f for f in report["families"] if f["family"] == FAMILY)
    assert (row["cwe"], row["filtered"]) == ("CWE-1471", 1)
    shown = sorted((r[1], r[4], r[5], r[7]) for r in _shown(client, scan_id, FAMILY))
    assert shown == [(10, "review", None, (DISAGREE,)), (20, "filtered", RULE, ())]
    sarif = client.get(f"/api/v1/scans/{scan_id}/report.sarif").json()
    before = client.get(f"/api/v1/scans/{baseline}/report.sarif").json()
    ours = _cwe_22(sarif, FAMILY)
    assert sorted(((r[2], r[6], r[7], r[8]) for r in ours), key=str) == sorted(
        [(PAIR_RULE, "review", None, False), (PAIR_RULE, "filtered", RULE, True)], key=str
    )
    for name in {f["family"] for f in old["families"]}:
        assert _cwe_22(sarif, name) == _cwe_22(before, name)
    with Session(engine) as session:
        runs = {
            (row.language, row.tool): row
            for row in session.scalars(select(ToolRun).where(ToolRun.scan_id == uuid.UUID(scan_id)))
        }
    pair_run = runs[("javascript", PASS)]
    assert pair_run.status == "completed" and pair_run.result_key
    assert pair_run.result_key.endswith(f"javascript/{PASS}.sarif")
    assert ("python", PASS) not in runs
