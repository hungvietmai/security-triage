"""Rule G6 (multi-cwe-v0.9): the JavaScript CWE-22 member filters a path proven server-chosen.

Tools are scripted at their boundary as in test_path_traversal_languages; the evidence pass of the
new member (`codeql-evidence-path-traversal`) is scripted here: its control query reports every
place js/path-injection reports, with a call as the related location, and its evidence query the
places a test says are proven. Everything between the tools' output and the API is the real code.

What must hold:
- multi-cwe-v0.9 is multi-cwe-v0.8 with the JavaScript CWE-22 member replaced, and that member
  detects exactly as path-traversal-js-v0.2;
- a place is filtered only with evidence at exactly its region, for js/path-injection alerts only,
  when the detection run and the evidence step completed and every other place in its call is
  proven too; anything else is kept with its reason;
- evidence for one place is never taken for another (a different span, or another argument);
- units, raw alerts, the Python CWE-22 run and every other family are those of multi-cwe-v0.8;
- a filtered alert stays in the database and in the exported SARIF, with the rule and evidence.
"""

import dataclasses
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.scans.models import ToolRun
from app.scanners.profile import CompositeProfile, DetectionProfile, load_member_profile
from app.triage.adjudicate import RUN_INCOMPLETE
from app.triage.path_evidence import (
    CALL_NOT_PROVEN,
    EVIDENCE_STEP_FAILED,
    FILTERED_DECISION,
    PATH_EVIDENCE_ADJUDICATION_VERSION,
    PATH_NOT_EXAMINED,
    PATH_NOT_PROVEN,
    RULE_WITHOUT_EVIDENCE,
)
from app.workflows.scans import task as scan_task
from app.workflows.scans.families import MEMBER_EVIDENCE_PASS, CompositeResult
from tests.workflows.scans.test_families import STEP
from tests.workflows.scans.test_legacy_golden import JS_TAINTED_ARGUMENT, _js_span
from tests.workflows.scans.test_path_traversal_js_family import OLD, _family, _in_units_once
from tests.workflows.scans.test_path_traversal_languages import (
    FAMILY,
    INPUTS,
    PASS,
    LanguageTools,
    _compose,
    _cwe_22,
    _scan,
    _shown,
)
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401
from tests.workflows.scans.test_xss_family import OWN, SQL_REGION, _js, _load

PROFILE = "multi-cwe-v0.9"
BASELINE = "multi-cwe-v0.8"
MEMBER = "path-traversal-js-v0.3"
OLD_MEMBER = "path-traversal-js-v0.2"
EVIDENCE_PASS = "codeql-evidence-path-traversal"
PACK = "rules/codeql/path-traversal-evidence-js-v0.1"
CONTROL = "st/cwe-22-js/reported-path"
EVIDENCE = "st/cwe-22-js/server-chosen-path"
RULE = "G6_JS_SERVER_CHOSEN_PATH"
# The places js/path-injection reports in LanguageTools: OWN also has a js/zipslip alert.
PLACES = {"own": OWN, "argument": _js_span(JS_TAINTED_ARGUMENT), "sql": SQL_REGION}


def _shifted(region: dict[str, Any]) -> dict[str, Any]:
    """The same place one column further: evidence about something else."""
    return {**region, "startColumn": region["startColumn"] + 1}


@dataclasses.dataclass
class EvidenceTools(LanguageTools):
    """LanguageTools plus the evidence pass of path-traversal-js-v0.3.

    `proven` names the places the evidence query reports; `call_of` maps a place to the call it is
    in (default: a call of its own); `shift_evidence` and `shift_control` name places whose result
    is reported one column off; `evidence_mode` is "completed", "failed" (raises), "partial" or
    "timeout".
    """

    proven: frozenset[str] = frozenset()
    call_of: dict[str, str] = dataclasses.field(default_factory=dict)
    shift_evidence: frozenset[str] = frozenset()
    shift_control: frozenset[str] = frozenset()
    evidence_mode: str = "completed"
    no_call: frozenset[str] = frozenset()
    evidence_calls: int = 0

    def analyze(self, **kwargs: Any) -> tuple[Any, list[Any], bool]:
        name = kwargs["name"]
        if name != EVIDENCE_PASS:
            return super().analyze(**kwargs)
        self.evidence_calls += 1
        assert kwargs["query_pack"].as_posix().endswith(PACK)
        member = load_member_profile(get_settings().triage_root, f"profiles/{MEMBER}/profile.json")
        assert isinstance(member, DetectionProfile) and member.evidence is not None
        assert list(kwargs["queries"]) == list(member.evidence.queries)
        assert kwargs["expected_query_sha256"] == member.evidence.queries
        assert kwargs["timeout_seconds"] == 180
        if self.evidence_mode == "failed":
            raise RuntimeError("Evidence queries produced no SARIF output")
        results = []
        for index, (place, region) in enumerate(sorted(PLACES.items())):
            call = self.call_of.get(place, place)
            call_region = {
                "startLine": 900 + sorted(PLACES).index(call),
                "startColumn": 1,
                "endLine": 900 + sorted(PLACES).index(call),
                "endColumn": 60,
            }
            control = _js(
                f"{name}:0:{index}",
                name,
                CONTROL,
                _shifted(region) if place in self.shift_control else region,
                [],
            )
            control["raw_result"] = (
                {}
                if place in self.no_call
                else {
                    "relatedLocations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "index.js"},
                                "region": call_region,
                            }
                        }
                    ]
                }
            )
            results.append(control)
            if place in self.proven:
                proof = _js(
                    f"{name}:1:{index}",
                    name,
                    EVIDENCE,
                    _shifted(region) if place in self.shift_evidence else region,
                    [],
                )
                proof["message"] = (
                    "This path is built only from values the server chooses; "
                    "multer configurations: index.js:3."
                )
                results.append(proof)
        (kwargs["output"] / f"{name}.sarif").write_text('{"runs": []}\n', encoding="utf-8")
        status = {"partial": "partial", "timeout": "timeout"}.get(self.evidence_mode, "completed")
        record = {**STEP, "status": status, "seconds": 2.0, "raw_findings": len(results)}
        return record, results, status == "completed"


def _decisions(result: CompositeResult) -> dict[str, tuple[Any, ...]]:
    """Each JavaScript CWE-22 place: disposition, decision, filter rule and reasons kept."""
    part = _family(result, FAMILY)
    regions = {name: (r["startLine"], r["startColumn"]) for name, r in PLACES.items()}
    decided = {a["unit_id"]: a for a in part.assessments}
    out = {}
    for unit in part.units:
        region = unit["reported_region"]
        corner = (region["startLine"], region["startColumn"])
        place = next(name for name, start in regions.items() if start == corner)
        a = decided[unit["unit_id"]]
        out[place] = (
            a["disposition"],
            a["decision_id"],
            a["adjudication"]["rule"],
            tuple(a["adjudication"]["kept_because"]),
        )
    return out


def _kept(reason: str) -> tuple[Any, ...]:
    return ("review", "K10_DETECTED_KEPT", None, (reason,))


FILTERED = ("filtered", FILTERED_DECISION, RULE, ())


# --- Profiles ---------------------------------------------------------------------------------


def test_v0_9_is_v0_8_with_the_javascript_cwe_22_member_replaced():
    ours, baseline = _load(PROFILE), _load(BASELINE)
    assert isinstance(ours, CompositeProfile) and isinstance(baseline, CompositeProfile)
    assert ours.composition == baseline.composition
    pairs = list(zip(ours.members, baseline.members, strict=True))
    for (family, member), (old_family, old_member) in pairs:
        assert family == old_family
        if member.profile_id == MEMBER:
            assert old_member.profile_id == OLD_MEMBER
            continue
        assert (member.profile_id, member.manifest_sha256) == (
            old_member.profile_id,
            old_member.manifest_sha256,
        )
    new = next(m for _, m in ours.members if m.profile_id == MEMBER)
    old = next(m for _, m in baseline.members if m.profile_id == OLD_MEMBER)
    assert isinstance(new, DetectionProfile) and isinstance(old, DetectionProfile)
    differ = {"config_id", "purpose"}
    assert {k: v for k, v in new.configs["javascript"].items() if k not in differ} == {
        k: v for k, v in old.configs["javascript"].items() if k not in differ
    }
    assert (new.rules, new.priority) == (old.rules, old.priority) and old.evidence is None
    assert new.evidence is not None
    assert (new.evidence.rule, new.evidence.control_rule, new.evidence.evidence_rule) == (
        RULE,
        CONTROL,
        EVIDENCE,
    )
    assert new.evidence.filterable_rules == ("js/path-injection",)
    assert new.evidence.languages == ("javascript",) and len(EVIDENCE_PASS) <= 32
    assert scan_task.worst_case_seconds(ours) == scan_task.worst_case_seconds(baseline) + 180
    assert scan_task.worst_case_seconds(ours) < scan_task.SOFT_TIME_LIMIT


# --- The rule on one JavaScript run -----------------------------------------------------------


def _same_as_v0_8(tmp_path: Path, ours: CompositeResult) -> None:
    """Everything but the JavaScript CWE-22 decisions is what multi-cwe-v0.8 produces."""
    baseline = _compose(tmp_path / "baseline", LanguageTools(), "javascript", BASELINE)
    for name in OLD["javascript"]:
        a, b = _family(ours, name), _family(baseline, name)
        assert (a.status, a.units, a.assessments) == (b.status, b.units, b.assessments)
    a, b = _family(ours, FAMILY), _family(baseline, FAMILY)
    assert (a.units, a.raw_finding_ids, a.status) == (b.units, b.raw_finding_ids, b.status)
    assert [x["finding_evidence"] for x in a.assessments] == [
        x["finding_evidence"] for x in b.assessments
    ]
    assert ours.findings == baseline.findings and _in_units_once(ours)


def test_proven_places_are_filtered_with_their_evidence(tmp_path):
    tools = EvidenceTools(proven=frozenset(PLACES))
    ours = _compose(tmp_path / "ours", tools, "javascript", PROFILE)
    assert _decisions(ours) == {
        # js/zipslip at the same place: the pack decides nothing about it, so the place stays.
        "own": _kept(RULE_WITHOUT_EVIDENCE),
        "argument": FILTERED,
        "sql": FILTERED,
    }
    step = ours.steps[EVIDENCE_PASS]
    assert (step["kind"], step["serves"], step["status"]) == (
        MEMBER_EVIDENCE_PASS,
        [FAMILY],
        "completed",
    )
    assert list(ours.steps).index(EVIDENCE_PASS) == list(ours.steps).index(PASS) + 1
    filtered = [a for a in _family(ours, FAMILY).assessments if a["disposition"] == "filtered"]
    for assessment in filtered:
        (evidence,) = assessment["adjudication"]["evidence"]
        assert assessment["adjudication"]["version"] == PATH_EVIDENCE_ADJUDICATION_VERSION
        assert evidence["kind"] == "server_chosen_path_proven" and evidence["rule"] == RULE
        assert evidence["pass"] == EVIDENCE_PASS
        assert evidence["evidence_raw_id"].startswith(f"{EVIDENCE_PASS}:1:")
        assert "multer configurations: index.js:3" in evidence["message"]
        assert evidence["refuted_raw_ids"] == [f["raw_id"] for f in assessment["finding_evidence"]]
        assert evidence["call"][0] >= 900
    _same_as_v0_8(tmp_path, ours)


def test_a_place_without_evidence_is_kept(tmp_path):
    ours = _compose(tmp_path, EvidenceTools(proven=frozenset({"argument"})), "javascript", PROFILE)
    assert _decisions(ours) == {
        "own": _kept(RULE_WITHOUT_EVIDENCE),
        "argument": FILTERED,
        "sql": _kept(PATH_NOT_PROVEN),
    }


def test_evidence_at_another_span_is_never_taken_for_the_alert(tmp_path):
    tools = EvidenceTools(
        proven=frozenset(PLACES),
        shift_evidence=frozenset({"argument"}),
        shift_control=frozenset({"sql"}),
    )
    ours = _compose(tmp_path, tools, "javascript", PROFILE)
    assert _decisions(ours) == {
        "own": _kept(RULE_WITHOUT_EVIDENCE),
        "argument": _kept(PATH_NOT_PROVEN),
        "sql": _kept(PATH_NOT_EXAMINED),
    }


def test_two_places_of_one_call_are_kept_together(tmp_path):
    # The mcphub pattern: rename(<proven upload path>, <path built from an archive's name>).
    tools = EvidenceTools(proven=frozenset({"argument"}), call_of={"sql": "argument"})
    ours = _compose(tmp_path, tools, "javascript", PROFILE)
    assert _decisions(ours) == {
        "own": _kept(RULE_WITHOUT_EVIDENCE),
        "argument": _kept(CALL_NOT_PROVEN),
        "sql": _kept(PATH_NOT_PROVEN),
    }
    # When both are proven, the call is filtered whole.
    both = EvidenceTools(proven=frozenset(PLACES), call_of={"sql": "argument"})
    assert _decisions(_compose(tmp_path / "both", both, "javascript", PROFILE)) == {
        "own": _kept(RULE_WITHOUT_EVIDENCE),
        "argument": FILTERED,
        "sql": FILTERED,
    }


def test_a_place_in_a_call_with_a_kept_rule_is_kept(tmp_path):
    # The zipslip place shares the call: it cannot be filtered, so neither can its neighbour.
    tools = EvidenceTools(proven=frozenset(PLACES), call_of={"argument": "own"})
    assert _decisions(_compose(tmp_path, tools, "javascript", PROFILE)) == {
        "own": _kept(RULE_WITHOUT_EVIDENCE),
        "argument": _kept(CALL_NOT_PROVEN),
        "sql": FILTERED,
    }


def test_a_control_result_without_its_call_keeps_the_place(tmp_path):
    # Without the call, the other arguments of that call are unknown: the place is never filtered.
    tools = EvidenceTools(proven=frozenset(PLACES), no_call=frozenset({"argument"}))
    assert _decisions(_compose(tmp_path, tools, "javascript", PROFILE)) == {
        "own": _kept(RULE_WITHOUT_EVIDENCE),
        "argument": _kept(PATH_NOT_EXAMINED),
        "sql": FILTERED,
    }


@pytest.mark.parametrize("mode", ["failed", "partial", "timeout"])
def test_an_unfinished_evidence_step_keeps_every_place(tmp_path, mode):
    tools = EvidenceTools(proven=frozenset(PLACES), evidence_mode=mode)
    ours = _compose(tmp_path / "ours", tools, "javascript", PROFILE)
    assert set(_decisions(ours).values()) == {_kept(EVIDENCE_STEP_FAILED)}
    assert ours.steps[EVIDENCE_PASS]["status"] == ("failed" if mode == "failed" else mode)
    assert _family(ours, FAMILY).status == "completed"
    _same_as_v0_8(tmp_path, ours)


@pytest.mark.parametrize("mode", ["partial", "failed-with-results"])
def test_an_unfinished_detection_run_runs_no_evidence_and_filters_nothing(tmp_path, mode):
    tools = EvidenceTools(proven=frozenset(PLACES), javascript_pt=mode)
    ours = _compose(tmp_path / "ours", tools, "javascript", PROFILE)
    baseline = _compose(
        tmp_path / "baseline", LanguageTools(javascript_pt=mode), "javascript", BASELINE
    )
    assert tools.evidence_calls == 0 and EVIDENCE_PASS not in ours.steps
    part = _family(ours, FAMILY)
    assert all(a["disposition"] == "review" for a in part.assessments)
    if part.assessments:
        assert {tuple(a["adjudication"]["kept_because"]) for a in part.assessments} == {
            (RUN_INCOMPLETE,)
        }
    assert [(p.family, len(p.units)) for p in ours.held] == [
        (p.family, len(p.units)) for p in baseline.held
    ]
    assert part.units == _family(baseline, FAMILY).units


def test_the_python_run_is_that_of_multi_cwe_v0_8(tmp_path):
    ours = _compose(tmp_path / "ours", EvidenceTools(proven=frozenset(PLACES)), "python", PROFILE)
    baseline = _compose(tmp_path / "baseline", LanguageTools(), "python", BASELINE)
    for name in OLD["python"]:
        a, b = _family(ours, name), _family(baseline, name)
        assert (a.profile_id, a.status, a.units, a.assessments) == (
            b.profile_id,
            b.status,
            b.units,
            b.assessments,
        )
    assert EVIDENCE_PASS not in ours.steps


# --- Through the worker, the database, the API and the exports --------------------------------


def test_v0_9_through_the_api_the_report_and_the_sarif_export(client, engine):
    tools = EvidenceTools(proven=frozenset(PLACES))
    scan_id, status = _scan(engine, tools, INPUTS["mixed"], PROFILE)
    baseline, _ = _scan(engine, LanguageTools(), INPUTS["mixed"], BASELINE)
    assert status == "completed"
    scan = client.get(f"/api/v1/scans/{scan_id}").json()
    (family,) = [f for f in scan["families"] if f["cwe"] == "CWE-22"]
    runs = {run["language"]: run for run in family["runs"]}
    assert runs["javascript"]["profile_id"] == MEMBER
    assert (runs["javascript"]["units"], runs["javascript"]["filtered"]) == (3, 2)
    old = client.get(f"/api/v1/scans/{baseline}").json()
    (old_family,) = [f for f in old["families"] if f["cwe"] == "CWE-22"]
    assert runs["python"] == {r["language"]: r for r in old_family["runs"]}["python"]
    for other in (f for f in scan["families"] if f["cwe"] != "CWE-22"):
        assert other == next(f for f in old["families"] if f["family"] == other["family"])

    report = client.get(f"/api/v1/scans/{scan_id}/report").json()
    rows = {
        row["language"]: row
        for row in next(f for f in report["families"] if f["cwe"] == "CWE-22")["languages"]
    }
    assert (rows["javascript"]["profile_id"], rows["javascript"]["filtered"]) == (MEMBER, 2)
    shown = [row for row in _shown(client, scan_id, FAMILY) if row[-1][0][0] == "javascript"]
    assert sorted((row[4], row[5]) for row in shown) == [
        ("filtered", RULE),
        ("filtered", RULE),
        ("review", None),
    ]
    # Every alert stays in the export, the filtered ones with their rule; nothing else changes.
    sarif = client.get(f"/api/v1/scans/{scan_id}/report.sarif").json()
    before = client.get(f"/api/v1/scans/{baseline}/report.sarif").json()
    ours, theirs = _cwe_22(sarif, FAMILY), _cwe_22(before, FAMILY)
    assert [r[:6] for r in ours] == [r[:6] for r in theirs]
    # Two alerts at the zipslip place (kept), one at each of the two filtered places.
    assert Counter(r[7] for r in ours if r[0] == "javascript") == Counter({None: 2, RULE: 2})
    assert {r[6] for r in ours if r[7] == RULE} == {"filtered"}
    assert all(r[7] is None for r in theirs if r[0] == "javascript")
    assert [r for r in ours if r[0] == "python"] == [r for r in theirs if r[0] == "python"]
    with Session(engine) as session:
        runs_stored = {
            (row.language, row.tool): row
            for row in session.scalars(select(ToolRun).where(ToolRun.scan_id == uuid.UUID(scan_id)))
        }
    evidence_run = runs_stored[("javascript", EVIDENCE_PASS)]
    assert evidence_run.status == "completed" and evidence_run.result_key
    assert evidence_run.result_key.endswith(f"javascript/{EVIDENCE_PASS}.sarif")
    assert ("python", EVIDENCE_PASS) not in runs_stored
