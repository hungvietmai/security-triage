"""CWE-22 as one analysis family with a member per language: multi-cwe-v0.8.

Tools are scripted at their boundary as in test_path_traversal_js_family; everything between the
tools' output and the API is the real code. multi-cwe-v0.8 is multi-cwe-v0.7 with the
JavaScript/TypeScript CWE-22 queries moved from the family path-traversal-js into path-traversal,
as that family's JavaScript member (path-traversal-js-v0.2).

What must hold, on a Python-only, a JavaScript-only and a mixed input:
- the Python run of path-traversal is that of multi-cwe-v0.7 (the same member, byte for byte);
- the JavaScript CWE-22 alerts are those of multi-cwe-v0.7, with the same rules, places,
  messages and decisions, all kept for review;
- the scan and its report show CWE-22 once, with each language's member, state and counts;
- each alert leads back to the tool run of its language and to its SARIF result;
- a language whose CWE-22 run is incomplete leaves the other language's results as they are.
"""

import dataclasses
import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.findings.models import Finding
from app.features.scans.models import ToolRun
from app.features.triage.models import UnitFinding
from app.scanners.profile import (
    ONE_MEMBER_PER_FAMILY,
    ONE_MEMBER_PER_FAMILY_AND_LANGUAGE,
    CompositeProfile,
    ProfileError,
    check_member_scopes,
    load_member_profile,
)
from app.workflows.scans import task as scan_task
from app.workflows.scans.detection import KEPT_DECISION, NO_FILTER_CONDITION
from app.workflows.scans.families import (
    FAMILY_OF_PROFILE,
    CompositeResult,
    members_of,
    scan_language_families,
)
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_composite_scan import _detail, _never_invoked, _units
from tests.workflows.scans.test_composite_scan import _scan as _seed
from tests.workflows.scans.test_families import SNAPSHOT, STEP, _workspace
from tests.workflows.scans.test_legacy_golden import js_locator
from tests.workflows.scans.test_path_traversal_js_family import (
    ALERTS,
    OLD,
    PLACES,
    QUERIES,
    PathTools,
    _family,
    _in_units_once,
)
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401
from tests.workflows.scans.test_ssrf_family import JS_FILES, PY_FILES
from tests.workflows.scans.test_xss_family import _js, _load

PROFILE = "multi-cwe-v0.8"
MEASURED = "multi-cwe-v0.7"
MEMBER = "path-traversal-js-v0.2"
MEASURED_MEMBER = "path-traversal-js-v0.1"
PYTHON_MEMBER = "path-traversal-v0.2"
FAMILY = "path-traversal"
MEASURED_FAMILY = "path-traversal-js"
PASS = "codeql-path-traversal"
MEASURED_PASS = "codeql-path-traversal-js"
INPUTS = {"python": PY_FILES, "javascript": JS_FILES, "mixed": {**PY_FILES, **JS_FILES}}


@dataclasses.dataclass
class LanguageTools(PathTools):
    """PathTools, plus the JavaScript CWE-22 pass under its multi-cwe-v0.8 name.

    In multi-cwe-v0.8 both languages have a pass named codeql-path-traversal: the Python one is
    the safety-evidence pack (scripted by the parent), the JavaScript one the two standard
    queries, scripted here with the alerts PathTools reports for multi-cwe-v0.7.
    """

    def analyze(self, **kwargs: Any) -> tuple[Any, list[Any], bool]:
        name, pack = kwargs["name"], kwargs["query_pack"].as_posix()
        if name != PASS or "javascript-queries" not in pack:
            return super().analyze(**kwargs)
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
            _js(f"{name}:0:{index}", name, rule, region, list(cwes))
            for index, (rule, region, cwes) in enumerate(ALERTS)
        ]
        (kwargs["output"] / f"{name}.sarif").write_text('{"runs": []}\n', encoding="utf-8")
        status = {"failed-with-results": "failed", "partial": "partial"}.get(
            self.javascript_pt, "completed"
        )
        record = {**STEP, "status": status, "seconds": 3.0, "raw_findings": len(alerts)}
        return record, alerts, status == "completed"


def _compose(tmp_path: Path, tools: PathTools, language: str, profile: str) -> CompositeResult:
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


def _scan(engine: Engine, tools: PathTools, files: dict[str, str], profile: str) -> tuple[str, str]:
    storage = FakeStorage()
    scan_id = _seed(engine, storage, files, profile)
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


def _seen(result: CompositeResult, family: str) -> list[tuple[Any, ...]]:
    """What a reviewer sees of a family's units in one run, without its name or raw IDs."""
    rules = {f["raw_id"]: (f["rule_id"], f["message"]) for f in result.findings}
    part = _family(result, family)
    decided = {a["unit_id"]: a for a in part.assessments}
    return sorted(
        (
            unit["path"],
            tuple(sorted(unit["reported_region"].items())),
            tuple(sorted(rules[raw] for raw in unit["raw_finding_ids"])),
            decided[unit["unit_id"]]["priority"],
            decided[unit["unit_id"]]["decision_id"],
            decided[unit["unit_id"]]["disposition"],
            tuple(decided[unit["unit_id"]]["adjudication"]["kept_because"]),
        )
        for unit in part.units
    )


def _shown(client: Any, scan_id: str, family: str) -> list[tuple[Any, ...]]:
    """A family's units as the API shows them, with their alerts, without family-named keys."""
    rows = []
    for unit in _units(client, scan_id, family=family):
        findings = _detail(client, scan_id, unit)["findings"]
        rows.append(
            (
                unit["path"],
                unit["start_line"],
                unit["priority"],
                unit["decision_id"],
                unit["disposition"],
                unit["filter_rule"],
                unit["reason"],
                tuple(unit["kept_because"]),
                unit["evidence_state"],
                tuple(
                    sorted(
                        (
                            f["language"],
                            f["rule_id"],
                            f["file_path"],
                            f["start_line"],
                            f["start_column"],
                            f["end_line"],
                            f["end_column"],
                            f["message"],
                            tuple(f["cwe_ids"]),
                            tuple(f["mapped_cwes"] or []),
                        )
                        for f in findings
                    )
                ),
            )
        )
    return sorted(rows)


def _cwe_22(sarif: dict[str, Any], family: str) -> list[tuple[Any, ...]]:
    """Every exported CWE-22 result of a family: its run, rule, place, message and decision."""
    return sorted(
        (
            run["properties"]["language"],
            run["tool"]["driver"]["name"],
            result["ruleId"],
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            tuple(sorted(result["locations"][0]["physicalLocation"]["region"].items())),
            result["message"]["text"],
            result["properties"]["securityTriage"]["disposition"],
            result["properties"]["securityTriage"]["filterRule"],
            "suppressions" in result,
        )
        for run in sarif["runs"]
        for result in run["results"]
        if result["properties"]["securityTriage"]["analysisFamily"] == family
    )


# --- Profiles and the member scope rule --------------------------------------------------------


def test_the_javascript_member_is_the_measured_member_under_the_cwe_22_family():
    ours = load_member_profile(get_settings().triage_root, f"profiles/{MEMBER}/profile.json")
    measured = load_member_profile(
        get_settings().triage_root, f"profiles/{MEASURED_MEMBER}/profile.json"
    )
    assert list(ours.configs) == list(measured.configs) == ["javascript"]
    differ = {"config_id", "purpose"}
    assert {k: v for k, v in ours.configs["javascript"].items() if k not in differ} == {
        k: v for k, v in measured.configs["javascript"].items() if k not in differ
    }
    assert ours.rules == measured.rules  # type: ignore[union-attr]
    assert (ours.priority, ours.policy_id) == (measured.priority, measured.policy_id)  # type: ignore[union-attr]
    assert FAMILY_OF_PROFILE[MEMBER] == FAMILY
    assert FAMILY_OF_PROFILE[MEASURED_MEMBER] == MEASURED_FAMILY
    assert FAMILY_OF_PROFILE[PYTHON_MEMBER] == FAMILY
    assert len(PASS) <= 32


def test_multi_cwe_v0_8_gives_cwe_22_one_member_per_language():
    ours, baseline = _load(PROFILE), _load("multi-cwe-v0.6")
    assert isinstance(ours, CompositeProfile) and ours.composition == (
        ONE_MEMBER_PER_FAMILY_AND_LANGUAGE
    )
    assert [(f, m.profile_id, m.manifest_sha256) for f, m in ours.members[:5]] == [
        (f, m.profile_id, m.manifest_sha256) for f, m in baseline.members
    ]
    cwe_22 = [(m.profile_id, list(m.configs)) for f, m in ours.members if f == FAMILY]
    assert cwe_22 == [(PYTHON_MEMBER, ["python"]), (MEMBER, ["javascript"])]
    assert {family for family, _ in ours.members} == {
        "command-injection",
        "path-traversal",
        "sql-injection",
        "cross-site-scripting",
        "ssrf",
    }
    assert scan_task.worst_case_seconds(ours) == scan_task.worst_case_seconds(_load(MEASURED))


def test_two_members_of_one_family_for_one_language_are_a_configuration_error():
    measured = _load(MEASURED)
    assert isinstance(measured, CompositeProfile)
    by_id = {m.profile_id: m for _, m in measured.members}
    # ssrf-v0.1 has a JavaScript configuration, as path-traversal-js-v0.2 does.
    ours = _load(PROFILE)
    assert isinstance(ours, CompositeProfile)
    member = next(m for _, m in ours.members if m.profile_id == MEMBER)
    overlap = [(FAMILY, by_id["ssrf-v0.1"]), (FAMILY, member)]
    with pytest.raises(ProfileError) as raised:
        check_member_scopes(overlap, ONE_MEMBER_PER_FAMILY_AND_LANGUAGE)
    assert str(raised.value) == (
        f"Analysis family '{FAMILY}' has two members for javascript: ssrf-v0.1 and {MEMBER}"
    )
    # Members of one family for different languages are refused by the older compositions.
    split = [(FAMILY, by_id[PYTHON_MEMBER]), (FAMILY, member)]
    check_member_scopes(split, ONE_MEMBER_PER_FAMILY_AND_LANGUAGE)
    with pytest.raises(ProfileError, match="one member per analysis family"):
        check_member_scopes(split, ONE_MEMBER_PER_FAMILY)
    older = dataclasses.replace(ours, composition=ONE_MEMBER_PER_FAMILY)
    with pytest.raises(ValueError, match="one member per analysis family"):
        members_of(older)
    with pytest.raises(ValueError, match="Unknown composition version"):
        members_of(dataclasses.replace(ours, composition="family-composition-v9"))


# --- One run of the composition per language ---------------------------------------------------


def test_the_python_run_is_that_of_multi_cwe_v0_7(tmp_path):
    ours = _compose(tmp_path / "ours", LanguageTools(), "python", PROFILE)
    measured = _compose(tmp_path / "measured", LanguageTools(), "python", MEASURED)
    assert [f.family for f in ours.families] == [f.family for f in measured.families]
    assert [f.family for f in ours.families] == OLD["python"]
    for name in OLD["python"]:
        a, b = _family(ours, name), _family(measured, name)
        assert (a.profile_id, a.status, a.units, a.assessments, a.raw_finding_ids) == (
            b.profile_id,
            b.status,
            b.units,
            b.assessments,
            b.raw_finding_ids,
        )
    assert _family(ours, FAMILY).profile_id == PYTHON_MEMBER
    assert ours.steps[PASS]["kind"] == "detection+evidence" == measured.steps[PASS]["kind"]


def test_the_javascript_cwe_22_alerts_are_those_of_multi_cwe_v0_7_under_one_family(tmp_path):
    ours = _compose(tmp_path / "ours", LanguageTools(), "javascript", PROFILE)
    measured = _compose(tmp_path / "measured", LanguageTools(), "javascript", MEASURED)
    assert [f.family for f in ours.families] == [*OLD["javascript"], FAMILY]
    assert [f.family for f in measured.families] == [*OLD["javascript"], MEASURED_FAMILY]
    for name in OLD["javascript"]:
        a, b = _family(ours, name), _family(measured, name)
        assert (a.status, a.units, a.assessments) == (b.status, b.units, b.assessments)
    family = _family(ours, FAMILY)
    assert (family.profile_id, family.status, len(family.units)) == (MEMBER, "completed", PLACES)
    assert _seen(ours, FAMILY) == _seen(measured, MEASURED_FAMILY)
    assert {row[3:] for row in _seen(ours, FAMILY)} == {
        ("U", KEPT_DECISION, "review", (NO_FILTER_CONDITION,))
    }
    assert ours.steps[PASS]["serves"] == [FAMILY] and MEASURED_PASS not in ours.steps
    assert ours.steps[PASS]["kind"] == "detection"
    assert _in_units_once(ours)


@pytest.mark.parametrize("mode", ["failed", "failed-with-results", "partial"])
def test_a_broken_javascript_cwe_22_run_is_that_of_multi_cwe_v0_7(tmp_path, mode):
    ours = _compose(tmp_path / "ours", LanguageTools(javascript_pt=mode), "javascript", PROFILE)
    measured = _compose(
        tmp_path / "measured", LanguageTools(javascript_pt=mode), "javascript", MEASURED
    )
    assert ours.status == measured.status == "partial"
    assert ours.steps[PASS]["status"] == measured.steps[MEASURED_PASS]["status"]
    assert _family(ours, FAMILY).status == _family(measured, MEASURED_FAMILY).status
    held = [(p.family, len(p.units)) for p in ours.held]
    assert held == [(FAMILY, n) for _, n in ((p.family, len(p.units)) for p in measured.held)]
    for name in OLD["javascript"]:
        a, b = _family(ours, name), _family(measured, name)
        assert (a.status, a.units, a.assessments) == (b.status, b.units, b.assessments)
    assert _in_units_once(ours)


# --- Through the worker, the database, the API and the exports --------------------------------


def test_the_api_accepts_the_one_family_profile(client, monkeypatch):
    project_id = client.post("/api/v1/projects", json={"name": "One"}).json()["id"]
    monkeypatch.setattr("app.workflows.scans.router.run_scan.delay", lambda scan_id: None)
    response = client.post(
        f"/api/v1/projects/{project_id}/scans",
        json={
            "source": {"kind": "npm", "package": "curling", "version": "0.2.0"},
            "profile": PROFILE,
        },
    )
    assert response.status_code == 202, response.text


@pytest.mark.parametrize("kind", ["python", "javascript", "mixed"])
def test_cwe_22_is_one_family_in_the_scan_and_the_report(client, engine, kind):
    scan_id, status = _scan(engine, LanguageTools(), INPUTS[kind], PROFILE)
    measured, _ = _scan(engine, LanguageTools(), INPUTS[kind], MEASURED)
    assert status == "completed"
    scan = client.get(f"/api/v1/scans/{scan_id}").json()
    cwe_22 = [f for f in scan["families"] if f["cwe"] == "CWE-22"]
    assert [f["family"] for f in cwe_22] == [FAMILY]
    (family,) = cwe_22
    languages = {
        "python": ["python"],
        "javascript": ["javascript"],
        "mixed": ["python", "javascript"],
    }
    runs = {run["language"]: run for run in family["runs"]}
    assert sorted(runs) == sorted(languages[kind])
    members = {"python": PYTHON_MEMBER, "javascript": MEMBER}
    assert {lang: run["profile_id"] for lang, run in runs.items()} == {
        lang: members[lang] for lang in runs
    }
    assert family["profile_id"] == (None if kind == "mixed" else members[kind])
    assert sum(run["units"] for run in runs.values()) == family["units"]
    assert sum(run["filtered"] for run in runs.values()) == family["filtered"]
    if "javascript" in runs:
        assert (runs["javascript"]["units"], runs["javascript"]["filtered"]) == (PLACES, 0)

    report = client.get(f"/api/v1/scans/{scan_id}/report").json()
    reported = [f for f in report["families"] if f["cwe"] == "CWE-22"]
    assert [f["family"] for f in reported] == [FAMILY]
    rows = {row["language"]: row for row in reported[0]["languages"]}
    assert {lang: row["profile_id"] for lang, row in rows.items()} == {
        lang: members[lang] for lang in runs
    }
    assert sum(row["candidates"] for row in rows.values()) == reported[0]["candidates"]
    ours = [c for c in report["candidates"] if c["analysis_family"] == FAMILY]
    assert {(c["language"], c["profile_id"]) for c in ours} == {
        (lang, members[lang]) for lang in runs if rows[lang]["candidates"]
    }
    # The Python units are those of multi-cwe-v0.7; the JavaScript ones are its CWE-22 units.
    python = [row for row in _shown(client, scan_id, FAMILY) if row[-1][0][0] == "python"]
    javascript = [row for row in _shown(client, scan_id, FAMILY) if row[-1][0][0] == "javascript"]
    assert python == [row for row in _shown(client, measured, FAMILY) if row[-1][0][0] == "python"]
    assert javascript == _shown(client, measured, MEASURED_FAMILY)
    assert all(row[4] == "review" and row[5] is None for row in javascript)
    # The exported results are those of v0.7, each in the run of its language and pass.
    sarif = client.get(f"/api/v1/scans/{scan_id}/report.sarif").json()
    old = client.get(f"/api/v1/scans/{measured}/report.sarif").json()
    exported, before = _cwe_22(sarif, FAMILY), _cwe_22(old, FAMILY) + _cwe_22(old, MEASURED_FAMILY)
    renamed = sorted((r[0], PASS if r[1] == MEASURED_PASS else r[1], *r[2:]) for r in before)
    assert exported == renamed
    assert {(r[0], r[1]) for r in exported} <= {("python", PASS), ("javascript", PASS)}


def test_each_javascript_cwe_22_alert_leads_to_its_tool_run_and_raw_sarif(client, engine):
    scan_id, _ = _scan(engine, LanguageTools(), INPUTS["mixed"], PROFILE)
    with Session(engine) as session:
        rows = session.execute(
            select(ToolRun.language, ToolRun.tool, ToolRun.result_key, Finding.rule_id)
            .join(Finding, Finding.tool_run_id == ToolRun.id)
            .join(UnitFinding, UnitFinding.finding_id == Finding.id)
            .where(ToolRun.scan_id == uuid.UUID(scan_id), ToolRun.tool == PASS)
        ).all()
    by_language: dict[str, list[str]] = {}
    for language, tool, key, rule in rows:
        assert key == f"scans/{scan_id}/{language}/{tool}.sarif"
        by_language.setdefault(language, []).append(rule)
    assert sorted(by_language) == ["javascript", "python"]
    assert sorted(by_language["javascript"]) == sorted(rule for rule, _, _ in ALERTS)
    units = _units(client, scan_id, family=FAMILY)
    for unit in units:
        detail = _detail(client, scan_id, unit)
        languages = {f["language"] for f in detail["findings"]}
        assert len(languages) == 1
        if languages == {"javascript"}:
            assert detail["policy_id"] == "path-traversal-js-detect-and-keep"
            assert {f["tool_pass"] for f in detail["findings"]} == {PASS}
            # The raw SARIF result is stored with the finding (scripted tools leave it empty).
            assert all(isinstance(f["raw_result"], dict) for f in detail["findings"])


@pytest.mark.parametrize("mode", ["failed-with-results", "partial"])
def test_the_python_results_are_kept_when_the_javascript_cwe_22_run_is_incomplete(
    client, engine, mode
):
    scan_id, status = _scan(engine, LanguageTools(javascript_pt=mode), INPUTS["mixed"], PROFILE)
    clean, _ = _scan(engine, LanguageTools(), INPUTS["mixed"], PROFILE)
    assert status == "partial"
    scan = client.get(f"/api/v1/scans/{scan_id}").json()
    family = next(f for f in scan["families"] if f["family"] == FAMILY)
    runs = {run["language"]: run for run in family["runs"]}
    assert runs["python"]["status"] == "completed"
    assert runs["javascript"]["status"] == ("partial" if mode == "partial" else "failed")
    shown, before = _shown(client, scan_id, FAMILY), _shown(client, clean, FAMILY)
    assert [r for r in shown if r[-1][0][0] == "python"] == [
        r for r in before if r[-1][0][0] == "python"
    ]
    for other in sorted({*OLD["python"], *OLD["javascript"]}):
        if other != FAMILY:
            assert _shown(client, scan_id, other) == _shown(client, clean, other)
    report = client.get(f"/api/v1/scans/{scan_id}/report").json()
    rows = {
        row["language"]: row
        for row in next(f for f in report["families"] if f["family"] == FAMILY)["languages"]
    }
    assert rows["python"]["status"] == "completed" and rows["python"]["candidates"] > 0
    assert rows["javascript"]["candidates"] == PLACES and rows["javascript"]["filtered"] == 0
    sarif = client.get(f"/api/v1/scans/{scan_id}/report.sarif").json()
    exported = _cwe_22(sarif, FAMILY)
    assert [r for r in exported if r[0] == "python"] == [
        r
        for r in _cwe_22(client.get(f"/api/v1/scans/{clean}/report.sarif").json(), FAMILY)
        if r[0] == "python"
    ]
    assert len([r for r in exported if r[0] == "javascript"]) == len(ALERTS)
    assert sum(len(run["results"]) for run in sarif["runs"]) == report["stages"]["raw_alerts"]


@pytest.mark.parametrize("mode", ["failed", "partial"])
def test_the_javascript_results_are_kept_when_the_python_cwe_22_run_is_incomplete(
    client, engine, mode
):
    broken = LanguageTools()
    broken.python.path_pass = mode
    scan_id, status = _scan(engine, broken, INPUTS["mixed"], PROFILE)
    clean, _ = _scan(engine, LanguageTools(), INPUTS["mixed"], PROFILE)
    assert status == "partial"
    scan = client.get(f"/api/v1/scans/{scan_id}").json()
    family = next(f for f in scan["families"] if f["family"] == FAMILY)
    runs = {run["language"]: run for run in family["runs"]}
    assert (runs["python"]["status"], runs["javascript"]["status"]) == (mode, "completed")
    shown, before = _shown(client, scan_id, FAMILY), _shown(client, clean, FAMILY)
    assert [r for r in shown if r[-1][0][0] == "javascript"] == [
        r for r in before if r[-1][0][0] == "javascript"
    ]
    for other in sorted({*OLD["python"], *OLD["javascript"]} - {FAMILY}):
        assert _shown(client, scan_id, other) == _shown(client, clean, other)
    report = client.get(f"/api/v1/scans/{scan_id}/report").json()
    rows = {
        row["language"]: row
        for row in next(f for f in report["families"] if f["family"] == FAMILY)["languages"]
    }
    assert (rows["javascript"]["status"], rows["javascript"]["candidates"]) == ("completed", PLACES)
    assert rows["python"]["status"] == mode
    sarif = client.get(f"/api/v1/scans/{scan_id}/report.sarif").json()
    old = client.get(f"/api/v1/scans/{clean}/report.sarif").json()
    assert [r for r in _cwe_22(sarif, FAMILY) if r[0] == "javascript"] == [
        r for r in _cwe_22(old, FAMILY) if r[0] == "javascript"
    ]
    assert sum(len(run["results"]) for run in sarif["runs"]) == report["stages"]["raw_alerts"]
