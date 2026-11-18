"""The path-traversal-js family (CWE-22, JavaScript/TypeScript) in multi-cwe-v0.7, six families.

The sources and scripted tools are those of test_ssrf_family: every tool is scripted at its
boundary, and everything between the tools' output and the API is the real code (classification by
pass, the detection member's units, the composition, the worker, persistence, the report and the
SARIF export). The new member's pass on the shared JavaScript database is scripted here.

What must hold: the five families of a multi-cwe-v0.6 scan come out exactly as in a multi-cwe-v0.6
scan of the same input, in both languages; the new family takes part in JavaScript only; every
CWE-22 alert is kept in exactly one unit of its own family, alerts at one place in one unit, nothing
filtered; a broken pass keeps what it reported and leaves every other family alone.
"""

import dataclasses
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.scanners.profile import CompositeProfile, DetectionProfile, load_member_profile
from app.workers.celery_app import celery_app
from app.workflows.scans import task as scan_task
from app.workflows.scans.detection import (
    DETECTION_UNIT_VERSION,
    KEPT_DECISION,
    NO_FILTER_CONDITION,
)
from app.workflows.scans.families import (
    FAMILIES,
    FAMILY_OF_PROFILE,
    NOT_RANKED,
    NOT_RANKED_DECISION,
    CompositeResult,
    members_of,
    scan_language_families,
)
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_composite_scan import _detail, _never_invoked, _units
from tests.workflows.scans.test_composite_scan import _scan as _seed
from tests.workflows.scans.test_families import SNAPSHOT, STEP, _workspace
from tests.workflows.scans.test_legacy_golden import JS_TAINTED_ARGUMENT, _js_span, js_locator
from tests.workflows.scans.test_sql_family import _decided, standard_pack  # noqa: F401
from tests.workflows.scans.test_ssrf_family import JS_FILES, PY_FILES, SsrfTools
from tests.workflows.scans.test_xss_family import OWN, SQL_REGION, _js, _load

MEMBER = "path-traversal-js-v0.1"
PROFILE = "multi-cwe-v0.7"
BASELINE = "multi-cwe-v0.6"
PT_PASS = "codeql-path-traversal-js"
PT_FAMILY = "path-traversal-js"
QUERIES = ["Security/CWE-022/TaintedPath.ql", "Security/CWE-022/ZipSlip.ql"]
OLD = {
    "python": ["command-injection", "path-traversal", "sql-injection", "ssrf"],
    "javascript": ["command-injection", "sql-injection", "cross-site-scripting", "ssrf"],
}
TAINTED_CWES = ["cwe-022", "cwe-023", "cwe-036", "cwe-073", "cwe-099"]
# (rule, region, reported CWEs): two rules at one place (one unit), one alert on the command
# argument CodeQL's command query reports, one on the region of a SQL alert.
ALERTS: list[tuple[str, dict[str, Any], list[str]]] = [
    ("js/path-injection", OWN, TAINTED_CWES),
    ("js/zipslip", OWN, ["cwe-022"]),
    ("js/path-injection", _js_span(JS_TAINTED_ARGUMENT), TAINTED_CWES),
    ("js/path-injection", SQL_REGION, TAINTED_CWES),
]
PLACES = 3


@dataclasses.dataclass
class PathTools(SsrfTools):
    """The tools of test_ssrf_family plus the CWE-22 pass on the shared JavaScript database.

    `javascript_pt` is "completed", "failed" (the analysis raised before writing SARIF),
    "failed-with-results" (it wrote its SARIF and then exited with an error) or "partial".
    """

    javascript_pt: str = "completed"
    pt_rule: str = ""

    def analyze(self, **kwargs: Any) -> tuple[Any, list[Any], bool]:
        name = kwargs["name"]
        if name != PT_PASS:
            return super().analyze(**kwargs)
        pack = kwargs["query_pack"].as_posix()
        self.calls.append(("javascript", name))
        assert pack.endswith("qlpacks/codeql/javascript-queries/2.4.6")
        assert list(kwargs["queries"]) == QUERIES
        member = load_member_profile(get_settings().triage_root, f"profiles/{MEMBER}/profile.json")
        assert (
            kwargs["expected_query_sha256"] == member.configs["javascript"]["codeql_query_sha256"]
        )
        assert kwargs["jobs"] == 1 and kwargs["timeout_seconds"] == 600
        if self.javascript_pt == "failed":
            raise RuntimeError("Evidence queries produced no SARIF output")
        alerts = [
            _js(f"{name}:0:{index}", name, self.pt_rule or rule, region, list(cwes))
            for index, (rule, region, cwes) in enumerate(ALERTS)
        ]
        (kwargs["output"] / f"{name}.sarif").write_text('{"runs": []}\n', encoding="utf-8")
        status = {"failed-with-results": "failed", "partial": "partial"}.get(
            self.javascript_pt, "completed"
        )
        record = {**STEP, "status": status, "seconds": 3.0, "raw_findings": len(alerts)}
        return record, alerts, status == "completed"


def _compose(
    tmp_path: Path, tools: PathTools, language: str, profile: str = PROFILE
) -> CompositeResult:
    files = JS_FILES if language == "javascript" else PY_FILES
    source, output = _workspace(tmp_path, language, files)
    return scan_language_families(
        language,
        members=members_of(_load(profile)),
        settings=get_settings(),
        source=source,
        files=sorted(files),
        output=output,
        snapshot_sha256=SNAPSHOT,
        run_pipeline_fn=tools.pipeline,
        invoke_fn=js_locator(1) if language == "javascript" else _never_invoked,  # type: ignore[arg-type]
        analyze_fn=tools.analyze,
        pass_fn=tools.member_pass,
    )


def _family(result: CompositeResult, name: str) -> Any:
    return next(family for family in result.families if family.family == name)


def _scan(engine: Engine, tools: PathTools, profile: str = PROFILE) -> tuple[str, str]:
    storage = FakeStorage()
    scan_id = _seed(engine, storage, {**PY_FILES, **JS_FILES}, profile)
    status = scan_task.execute_scan(
        uuid.UUID(scan_id),
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=tools.pipeline,
        invoke_fn=js_locator(1),  # type: ignore[arg-type]
        analyze_fn=tools.analyze,
        pass_fn=tools.member_pass,
    )
    return scan_id, status


def _in_units_once(result: CompositeResult) -> bool:
    in_units = Counter(
        raw_id
        for units in (
            *(family.units for family in result.families),
            *(part.units for part in result.held),
        )
        for unit in units
        for raw_id in unit["raw_finding_ids"]
    )
    return sorted(in_units) == sorted(f["raw_id"] for f in result.findings) and set(
        in_units.values()
    ) <= {1}


# --- Profiles ----------------------------------------------------------------------------------


def test_the_member_pins_the_two_standard_cwe_22_queries_for_javascript_only():
    member = load_member_profile(get_settings().triage_root, f"profiles/{MEMBER}/profile.json")
    assert isinstance(member, DetectionProfile) and member.unit_merge is None
    assert list(member.configs) == ["javascript"]
    config = member.configs["javascript"]
    assert config["scanners"] == ["codeql"] and config["semgrep_rules"] == []
    assert config["codeql_queries"] == QUERIES == list(config["codeql_query_sha256"])
    assert (config["jobs"], config["timeout_seconds"]) == (1, 600)
    assert member.rules == {
        "javascript": {"js/path-injection": ["CWE-22"], "js/zipslip": ["CWE-22"]}
    }
    assert (member.priority, member.policy_id) == ("U", "path-traversal-js-detect-and-keep")
    assert FAMILY_OF_PROFILE[MEMBER] == PT_FAMILY and FAMILIES[PT_FAMILY].cwe == "CWE-22"
    # The Python CWE-22 member stays the safety-evidence profile of its own family.
    assert FAMILY_OF_PROFILE["path-traversal-v0.2"] == "path-traversal"
    # The pass name is stored in tool_runs.tool, a column of 32 characters.
    assert len(PT_PASS) <= 32


def test_the_six_family_profile_adds_one_member_to_the_five_of_v0_6():
    new, old = _load(PROFILE), _load(BASELINE)
    assert isinstance(new, CompositeProfile)
    assert [family for family, _ in new.members] == [*[f for f, _ in old.members], PT_FAMILY]
    assert [(f, m.profile_id, m.manifest_sha256) for f, m in new.members[:5]] == [
        (f, m.profile_id, m.manifest_sha256) for f, m in old.members
    ]


def test_the_time_limits_cover_the_six_family_profile_within_the_broker_timeout():
    new, old = _load(PROFILE), _load(BASELINE)
    # One more pass of 600 s, in JavaScript only.
    assert scan_task.worst_case_seconds(new) == scan_task.worst_case_seconds(old) + 600
    assert scan_task.worst_case_seconds(new) < scan_task.SOFT_TIME_LIMIT < scan_task.TIME_LIMIT
    visibility = celery_app.conf.broker_transport_options["visibility_timeout"]
    assert scan_task.TIME_LIMIT < visibility


# --- One run of the composition per language ---------------------------------------------------


@pytest.mark.parametrize("language", ["python", "javascript"])
def test_the_other_five_families_are_those_of_multi_cwe_v0_6(tmp_path, language):
    tools = PathTools()
    new = _compose(tmp_path / "new", tools, language)
    old = _compose(tmp_path / "old", PathTools(), language, profile=BASELINE)
    expected = [*OLD[language], PT_FAMILY] if language == "javascript" else OLD[language]
    assert [f.family for f in new.families] == expected
    assert [f.family for f in old.families] == OLD[language]
    for name in OLD[language]:
        ours, theirs = _family(new, name), _family(old, name)
        assert (ours.status, ours.units, ours.assessments, ours.raw_finding_ids) == (
            theirs.status,
            theirs.units,
            theirs.assessments,
            theirs.raw_finding_ids,
        )
    assert new.status == old.status == "completed"
    names = [name for _, name in tools.calls]
    if language == "javascript":
        assert new.steps[PT_PASS]["serves"] == [PT_FAMILY]
        assert new.steps[PT_PASS]["kind"] == "detection"
        assert names[-1] == PT_PASS and names.count(PT_PASS) == 1
    else:
        assert PT_PASS not in names and PT_PASS not in new.steps


def test_every_cwe_22_alert_is_kept_in_its_own_family_and_nothing_is_filtered(tmp_path):
    result = _compose(tmp_path, PathTools(), "javascript")
    family = _family(result, PT_FAMILY)
    assert family.status == "completed" and family.result is not None
    assert family.result.unit_version == DETECTION_UNIT_VERSION
    routed = [r for r in result.classification if r["analysis_family"] == PT_FAMILY]
    assert sorted(r["raw_id"] for r in routed) == [f"{PT_PASS}:0:{i}" for i in range(len(ALERTS))]
    assert {r["tool_pass"] for r in routed} == {PT_PASS}
    assert {tuple(r["mapped_cwes"]) for r in routed} == {("CWE-22",)}
    # Two rules at one place make one unit; each alert keeps its rule and CWE tags.
    assert len(family.units) == PLACES
    shared = next(u for u in family.units if len(u["raw_finding_ids"]) == 2)
    assert sorted(shared["raw_finding_ids"]) == [f"{PT_PASS}:0:0", f"{PT_PASS}:0:1"]
    assert {
        (
            a["priority"],
            a["decision_id"],
            a["disposition"],
            tuple(a["adjudication"]["kept_because"]),
        )
        for a in family.assessments
    } == {("U", KEPT_DECISION, "review", (NO_FILTER_CONDITION,))}
    assert _in_units_once(result)


def test_cwe_22_alerts_at_another_familys_place_stay_separate_units(tmp_path):
    result = _compose(tmp_path, PathTools(), "javascript")
    ours = _family(result, PT_FAMILY).units
    raw = {r for u in ours for r in u["raw_finding_ids"]}
    ids = {u["unit_id"] for u in ours}
    for other in OLD["javascript"]:
        units = _family(result, other).units
        assert not raw & {r for u in units for r in u["raw_finding_ids"]}
        assert not ids & {u["unit_id"] for u in units}
    places = {(u["path"], tuple(sorted(u["reported_region"].items()))) for u in ours}
    assert ("index.js", tuple(sorted(_js_span(JS_TAINTED_ARGUMENT).items()))) in places


@pytest.mark.parametrize(
    ("mode", "status", "units", "held", "decision", "kept"),
    [
        ("failed", "failed", 0, 0, None, None),
        # Held units are one per reported place, like the family's own units.
        ("failed-with-results", "failed", 0, PLACES, NOT_RANKED_DECISION, [NOT_RANKED]),
        ("partial", "partial", PLACES, 0, KEPT_DECISION, ["run_incomplete", NO_FILTER_CONDITION]),
    ],
)
def test_a_broken_cwe_22_pass_keeps_its_alerts_and_leaves_the_other_families_alone(
    tmp_path, mode, status, units, held, decision, kept
):
    result = _compose(tmp_path / "broken", PathTools(javascript_pt=mode), "javascript")
    clean = _compose(tmp_path / "clean", PathTools(), "javascript")
    for name in OLD["javascript"]:
        ours, theirs = _family(result, name), _family(clean, name)
        assert (ours.status, ours.units, ours.assessments) == (
            theirs.status,
            theirs.units,
            theirs.assessments,
        )
    family = _family(result, PT_FAMILY)
    assert (family.status, len(family.units)) == (status, units)
    assert result.status == "partial"
    assert result.steps[PT_PASS]["status"] == ("partial" if mode == "partial" else "failed")
    held_units = [unit for part in result.held for unit in part.units]
    assert len(held_units) == held
    assessments = [a for part in result.held for a in part.assessments] + list(family.assessments)
    if decision is not None:
        assert {a["decision_id"] for a in assessments} == {decision}
        assert {tuple(a["adjudication"]["kept_because"]) for a in assessments} == {tuple(kept)}
        assert {(a["priority"], a["disposition"]) for a in assessments} == {("U", "review")}
    assert _in_units_once(result)


def test_a_cwe_22_alert_of_a_rule_the_profile_does_not_pin_is_held_unranked(tmp_path):
    result = _compose(tmp_path, PathTools(pt_rule="js/path-injection-experimental"), "javascript")
    family = _family(result, PT_FAMILY)
    assert (family.status, family.units) == ("failed", [])
    (part,) = result.held
    assert part.family == PT_FAMILY and len(part.units) == PLACES
    assert _family(result, "cross-site-scripting").status == "completed"


# --- Through the worker, the database, the API and the exports --------------------------------


def test_the_api_accepts_the_six_family_profile(client, monkeypatch):
    project_id = client.post("/api/v1/projects", json={"name": "Six"}).json()["id"]
    monkeypatch.setattr("app.workflows.scans.router.run_scan.delay", lambda scan_id: None)
    response = client.post(
        f"/api/v1/projects/{project_id}/scans",
        json={
            "source": {"kind": "npm", "package": "curling", "version": "0.2.0"},
            "profile": PROFILE,
        },
    )
    assert response.status_code == 202, response.text
    assert client.get(f"/api/v1/scans/{response.json()['scan_id']}").json()["profile"] == PROFILE


def _pt_results(sarif: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        r
        for run in sarif["runs"]
        for r in run["results"]
        if r["properties"]["securityTriage"]["analysisFamily"] == PT_FAMILY
    ]


def test_a_six_family_scan_is_stored_and_exported_with_every_cwe_22_alert(client, engine):
    scan_id, status = _scan(engine, PathTools())
    baseline, _ = _scan(engine, PathTools(), profile=BASELINE)
    assert status == "completed"
    scan = client.get(f"/api/v1/scans/{scan_id}").json()
    families = {f["family"]: f for f in scan["families"]}
    assert list(families)[-1] == PT_FAMILY and len(families) == 6
    ours = families[PT_FAMILY]
    assert (ours["cwe"], ours["profile_id"]) == ("CWE-22", MEMBER)
    assert (ours["units"], ours["review"], ours["filtered"], ours["held"]) == (PLACES, PLACES, 0, 0)
    assert [(r["language"], r["status"], r["raw_findings"]) for r in ours["runs"]] == [
        ("javascript", "completed", len(ALERTS))
    ]
    tool_runs = {(run["language"], run["tool"]): run["status"] for run in scan["tool_runs"]}
    assert tool_runs[("javascript", PT_PASS)] == "completed"
    assert ("python", PT_PASS) not in tool_runs
    # The other five families read exactly as in a multi-cwe-v0.6 scan of the same input.
    for family in sorted({*OLD["python"], *OLD["javascript"]}):
        assert sorted(map(_decided, _units(client, scan_id, family=family))) == sorted(
            map(_decided, _units(client, baseline, family=family))
        )
    units = _units(client, scan_id, family=PT_FAMILY)
    assert len(units) == PLACES
    assert {
        (u["priority"], u["disposition"], u["decision_id"], u["evidence_state"]) for u in units
    } == {("U", "review", KEPT_DECISION, "insufficient")}
    findings = [f for u in units for f in _detail(client, scan_id, u)["findings"]]
    assert {f["tool_pass"] for f in findings} == {PT_PASS}
    assert sorted(f["rule_id"] for f in findings) == sorted(rule for rule, _, _ in ALERTS)

    report = client.get(f"/api/v1/scans/{scan_id}/report").json()
    assert report["raw_alerts"][PT_PASS] == len(ALERTS)
    family = next(f for f in report["families"] if f["family"] == PT_FAMILY)
    assert (family["raw_alerts"], family["units"], family["main_list"], family["filtered"]) == (
        len(ALERTS),
        PLACES,
        PLACES,
        0,
    )
    sarif = client.get(f"/api/v1/scans/{scan_id}/report.sarif").json()
    exported = _pt_results(sarif)
    assert sorted(
        (
            r["ruleId"],
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            r["locations"][0]["physicalLocation"]["region"]["startLine"],
            r["locations"][0]["physicalLocation"]["region"]["startColumn"],
        )
        for r in exported
    ) == sorted(
        (rule, "index.js", region["startLine"], region["startColumn"]) for rule, region, _ in ALERTS
    )
    for result in exported:
        triage = result["properties"]["securityTriage"]
        assert (triage["analysisFamily"], triage["cwe"]) == (PT_FAMILY, "CWE-22")
        assert triage["mappedCwes"] == ["CWE-22"]
        assert (triage["disposition"], triage["filterRule"], triage["ranked"]) == (
            "review",
            None,
            True,
        )
        assert "suppressions" not in result
    assert sum(len(run["results"]) for run in sarif["runs"]) == report["stages"]["raw_alerts"]


def test_a_failed_cwe_22_pass_keeps_its_alerts_and_the_other_families(client, engine):
    scan_id, status = _scan(engine, PathTools(javascript_pt="failed-with-results"))
    clean, _ = _scan(engine, PathTools())
    assert status == "partial"
    scan = client.get(f"/api/v1/scans/{scan_id}").json()
    assert scan["status"] == "partial" and PT_FAMILY in scan["error_message"]
    ours = next(f for f in scan["families"] if f["family"] == PT_FAMILY)
    assert [(r["language"], r["status"]) for r in ours["runs"]] == [("javascript", "failed")]
    assert (ours["units"], ours["filtered"], ours["held"]) == (PLACES, 0, PLACES)
    units = _units(client, scan_id, family=PT_FAMILY)
    assert {(u["decision_id"], u["evidence_state"], u["disposition"]) for u in units} == {
        (NOT_RANKED_DECISION, "unavailable", "review")
    }
    for family in sorted({*OLD["python"], *OLD["javascript"]}):
        assert sorted(map(_decided, _units(client, scan_id, family=family))) == sorted(
            map(_decided, _units(client, clean, family=family))
        )
    sarif = client.get(f"/api/v1/scans/{scan_id}/report.sarif").json()
    assert len(_pt_results(sarif)) == len(ALERTS)
    report = client.get(f"/api/v1/scans/{scan_id}/report").json()
    assert sum(len(run["results"]) for run in sarif["runs"]) == report["stages"]["raw_alerts"]
