"""path-traversal-v0.7 and multi-cwe-v0.30: the barrier evidence of CWE-22 Python on merged units.

Stage 2a of docs/plans/pipeline-py.md. The member is path-traversal-v0.6 (three tools, merged at
located file-access calls, review scope) whose CodeQL pass runs the profile's own pack: the
baseline query, the evidence query with the proven barriers and the tar-slip query. The pinned
location ledger of path-traversal-v0.5 decides each baseline location; a merged unit is filtered
only when every alert in it is refuted (test_path_barrier_units checks the rule itself).

The sources are synthetic and the tools are scripted at their boundary. What must hold: the
manifests pin what the design says; a CodeQL-only unit is decided as v0.5 decides its location; a
unit that also holds another tool's alert is kept and counted; adjudication comes before the
review scope; the composite stays under the task's soft time limit and stores the decisions.
"""

import dataclasses
import json
from collections import Counter
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from app.core.config import Settings, get_settings
from app.scanners.profile import (
    DetectionBarriers,
    ProfileError,
    _detection_barriers,
    _detection_pass_timeouts,
    pass_timeout_seconds,
)
from app.triage.path_barrier_units import (
    CALLS_NOT_LOCATED,
    OTHER_ALERT_OPEN,
    UNIT_KEPT,
    lost_against_locations,
)
from app.triage.safety_evidence import HIDDEN, KEPT
from app.workflows.scans import task as scan_task
from app.workflows.scans.detection import KEPT_DECISION
from app.workflows.scans.families import members_of
from tests.workflows.scans import test_python_families_composite as composite_test
from tests.workflows.scans import test_python_family_members as members
from tests.workflows.scans.test_scan_modes import no_object_store  # noqa: F401
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401
from tests.workflows.scans.test_sql_multitool import FILES

MEMBER, OLD_MEMBER = "path-traversal-v0.7", "path-traversal-v0.6"
COMPOSITE, OLD_COMPOSITE = "multi-cwe-v0.30", "multi-cwe-v0.29"
PACK = "rules/codeql/path-traversal-py-v0.3"
BASELINE, EVIDENCE = "st/cwe-22/none", "st/cwe-22/all"
QUERIES = ["queries/cwe22_none.ql", "queries/cwe22_all.ql", "queries/TarSlip.ql"]
FAMILY = "path-traversal"
SOURCE = members.PATH_SOURCE
APP, VIEWS, TEST_FILE = "paths.py", "views.py", "tests/test_paths.py"
SCANNED = {APP: SOURCE, VIEWS: SOURCE, TEST_FILE: SOURCE}


def _pack(path: str, raw_id: str, rule: str, region: dict[str, Any], source: dict[str, Any]) -> Any:
    """A result of one of the pack's two queries: its sink region and the source it names."""
    finding = members._at(path, raw_id, "codeql", rule, region, ["CWE-22"])
    finding["raw_result"] = {
        "relatedLocations": [
            {
                "id": 1,
                "physicalLocation": {"artifactLocation": {"uri": path}, "region": source},
            }
        ]
    }
    return finding


def _findings(profile: Any) -> list[Any]:
    """Per file: line 8 refuted by the barriers, line 12 still reported; see the cases below."""
    joined = members._region(SOURCE, 8, "os.path.join(BASE, name)")
    opened = members._region(SOURCE, 8, "open(os.path.join(BASE, name))")
    read = members._region(SOURCE, 7, 'request.args["n"]')
    sent = members._region(SOURCE, 12, 'request.args["p"]')
    built = members._region(SOURCE, 16, 'os.path.join(BASE, request.GET["n"])')
    semgrep_open = members._staged(profile, FAMILY, "path-traversal-open", "/flask/")
    found: list[Any] = []
    for path in SCANNED:
        # Line 8: the baseline query reports the flow, the evidence query no longer does.
        found.append(_pack(path, f"codeql:{path}:8", BASELINE, joined, read))
        # Line 12: both queries report the flow.
        found.append(_pack(path, f"codeql:{path}:12", BASELINE, sent, sent))
        found.append(_pack(path, f"codeql:{path}:12e", EVIDENCE, sent, sent))
    # views.py only: Semgrep reports the open(...) call whose CodeQL flow the barriers refute.
    found.append(members._at(VIEWS, "semgrep:views", "semgrep", semgrep_open, opened, ["CWE-22"]))
    # A tar-slip alert outside any located call: no barrier evidence applies to it.
    found.append(members._at(APP, "codeql:tar", "codeql", "py/tarslip", built, ["cwe-022"]))
    return found


def _place(result: Any) -> dict[tuple[str, int], tuple[Any, Any]]:
    assessments = {a["unit_id"]: a for a in result.assessments}
    return {
        (str(u["path"]), int(u["reported_region"]["startLine"])): (u, assessments[u["unit_id"]])
        for u in result.units
    }


# --- Manifests --------------------------------------------------------------------------------


def test_the_member_is_v0_6_with_its_own_pack_time_limits_and_the_barrier_rule():
    new, old = members._member(MEMBER), members._member(OLD_MEMBER)
    assert new.barriers == DetectionBarriers(
        rule="G1_CODEQL_SAFETY_EVIDENCE",
        languages=("python",),
        baseline_rule=BASELINE,
        evidence_rule=EVIDENCE,
    )
    assert (old.barriers, new.evidence, new.unit_merge) == (None, None, old.unit_merge)
    config, before = new.configs["python"], old.configs["python"]
    for key in ("scanners", "semgrep_rules", "bandit", "review_scope", "semgrep_target_selection"):
        assert config[key] == before[key]
    assert (config["codeql_query_pack"], config["codeql_queries"]) == (PACK, QUERIES)
    # Byte copies: the hashes path-traversal-v0.2 and path-traversal-v0.6 pin for the originals.
    settings = get_settings()
    v02 = json.loads(
        (settings.triage_root / "profiles/path-traversal-v0.2/python.json").read_text("utf-8")
    )
    for query in ("queries/cwe22_none.ql", "queries/cwe22_all.ql"):
        assert config["codeql_query_sha256"][query] == v02["codeql_query_sha256"][query]
    assert (
        config["codeql_query_sha256"]["queries/TarSlip.ql"]
        == before["codeql_query_sha256"]["Security/CWE-022/TarSlip.ql"]
    )
    # The CodeQL pass keeps the 1200 s of v0.5; the pattern passes have limits of their own.
    assert config["timeout_seconds"] == v02["timeout_seconds"] == 1200
    assert pass_timeout_seconds(config, "semgrep") == 240
    assert pass_timeout_seconds(config, "bandit") == 120
    assert pass_timeout_seconds(config, "codeql") == 1200
    assert pass_timeout_seconds(before, "semgrep") == before["timeout_seconds"]
    assert set(new.rules["python"]) - set(old.rules["python"]) == {BASELINE, EVIDENCE}
    assert set(old.rules["python"]) - set(new.rules["python"]) == {"py/path-injection"}


def test_the_composite_is_v0_29_with_this_member_and_fits_the_time_limit():
    mine, theirs = members._composite(COMPOSITE), members._composite(OLD_COMPOSITE)
    members_of(mine)
    ours = [(family, m.profile_id, m.manifest_sha256) for family, m in mine.members]
    base = [(family, m.profile_id, m.manifest_sha256) for family, m in theirs.members]
    assert [(f, p) for f, p, _ in ours if (f, p, _) not in base] == [(FAMILY, MEMBER)]
    assert [(f, p) for f, p, _ in base if (f, p, _) not in ours] == [(FAMILY, OLD_MEMBER)]
    worst = scan_task.worst_case_seconds(mine)
    # v0.6 has three passes of 500 s; this member 240 s, 120 s and 1200 s.
    assert worst == scan_task.worst_case_seconds(theirs) - 3 * 500 + 240 + 120 + 1200
    assert worst <= scan_task.SOFT_TIME_LIMIT
    assert not {MEMBER, COMPOSITE} & set(get_settings().scan_profiles)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"schema": 1}, "schema-2"),
        ({"evidence": {}}, "schema-2"),
        ({"barrier_evidence.rule": "G10_SQL_TEXT_NOT_DATA"}, "G1_CODEQL_SAFETY_EVIDENCE"),
        ({"barrier_evidence.languages": ["javascript"]}, "G1_CODEQL_SAFETY_EVIDENCE"),
        ({"units": "sql-call-site-v1"}, "file-access calls"),
        ({"barrier_evidence.evidence_rule": BASELINE}, "two different pinned rules"),
        ({"barrier_evidence.baseline_rule": "py/unknown"}, "two different pinned rules"),
        ({"no_pack": True}, "own query pack"),
        ({"null_pack": True}, "own query pack"),
        # The evidence query is pinned and mapped but would not run: silence would filter.
        ({"drop_query": "queries/cwe22_all.ql"}, "both of its queries"),
        ({"drop_query": "queries/cwe22_none.ql"}, "both of its queries"),
        # A library the queries import must be pinned like the queries themselves.
        ({"unpin": "rules/codeql/path-traversal-py-v0.3/SafetyEvidence.qll"}, "does not pin"),
    ],
)
def test_the_loader_refuses_barrier_evidence_it_cannot_run(change: dict[str, Any], message: str):
    profile = members._member(MEMBER)
    raw: dict[str, Any] = {
        "schema": 2,
        "barrier_evidence": {
            "rule": "G1_CODEQL_SAFETY_EVIDENCE",
            "languages": ["python"],
            "baseline_rule": BASELINE,
            "evidence_rule": EVIDENCE,
        },
    }
    configs = {"python": dict(profile.configs["python"])}
    unit_merge = "path-call-site-v1"
    manifest = json.loads(
        (profile.root / f"profiles/{MEMBER}/profile.json").read_text(encoding="utf-8")
    )
    files = {path: (profile.root / path).read_bytes() for path in manifest["files"]}
    for key, value in change.items():
        if key == "units":
            unit_merge = value
        elif key == "no_pack":
            del configs["python"]["codeql_query_pack"]
        elif key == "null_pack":
            configs["python"]["codeql_query_pack"] = None
        elif key == "drop_query":
            configs["python"]["codeql_queries"] = [
                query for query in configs["python"]["codeql_queries"] if query != value
            ]
        elif key == "unpin":
            del files[value]
        elif key.startswith("barrier_evidence."):
            raw["barrier_evidence"][key.split(".", 1)[1]] = value
        else:
            raw[key] = value
    with pytest.raises(ProfileError, match=message):
        _detection_barriers(raw, configs, profile.rules, unit_merge, files, profile.root)


@pytest.mark.parametrize(
    "limits",
    [{}, [], {"codeql": 100}, {"bandit": 0}, {"semgrep": True}, {"semgrep": "240"}],
)
def test_the_loader_refuses_time_limits_it_cannot_apply(limits: Any):
    config = {"scanners": ["semgrep", "codeql"], "pass_timeout_seconds": limits}
    with pytest.raises(ProfileError):
        _detection_pass_timeouts(config)


# --- The member alone ---------------------------------------------------------------------------


def test_units_are_decided_by_the_location_ledger_and_kept_when_another_tool_alerts(tmp_path):
    profile = members._member(MEMBER)
    result, seen = members._scan(tmp_path, profile, FAMILY, SCANNED, _findings(profile))
    assert seen["python_query_pack"].as_posix().endswith(PACK)
    assert seen["codeql_queries"] == QUERIES
    places = _place(result)
    assert set(places) == {(path, line) for path in SCANNED for line in (8, 12)} | {(APP, 16)}

    # A CodeQL-only unit whose flow the barriers refute: filtered as path-traversal-v0.5 does.
    unit, assessment = places[(APP, 8)]
    assert (unit["tools"], unit["callee"]) == (["codeql"], "open")
    assert (assessment["disposition"], assessment["priority"], assessment["decision_id"]) == (
        "filtered",
        "P4",
        HIDDEN,
    )
    assert assessment["adjudication"]["rule"] == "G1_CODEQL_SAFETY_EVIDENCE"
    # The flow is still reported by the evidence query: kept at P1, the unit holds both results.
    unit, assessment = places[(APP, 12)]
    assert len(unit["raw_finding_ids"]) == 2
    assert (assessment["disposition"], assessment["priority"], assessment["decision_id"]) == (
        "review",
        "P1",
        KEPT,
    )
    # The same refuted flow, but Semgrep reports the call too: no evidence rule for that alert.
    unit, assessment = places[(VIEWS, 8)]
    assert unit["tools"] == ["codeql", "semgrep"]
    assert (assessment["disposition"], assessment["priority"], assessment["decision_id"]) == (
        "review",
        "U",
        UNIT_KEPT,
    )
    assert OTHER_ALERT_OPEN in assessment["adjudication"]["kept_because"]
    # A tar-slip alert alone is not the rule's to decide: the unit is the merge's, unchanged.
    unit, assessment = places[(APP, 16)]
    assert (assessment["disposition"], assessment["priority"], assessment["decision_id"]) == (
        "review",
        "U",
        KEPT_DECISION,
    )
    # Adjudication first, scope after: in test code the filtered unit keeps its record and only
    # the unit still under review leaves the list.
    assert places[(TEST_FILE, 8)][1]["disposition"] == "filtered"
    assert places[(TEST_FILE, 12)][1]["disposition"] == "out_of_scope"
    assert places[(TEST_FILE, 12)][1]["decision_id"] == "S1_OUTSIDE_REVIEW_SCOPE"
    # Six baseline locations; the ledger filters three, one of them kept by the Semgrep alert.
    assert lost_against_locations(result.assessments) == {
        "locations": 6,
        "filtered_by_ledger": 3,
        "in_filtered_units": 2,
        "kept_other_alert": 1,
        "kept_other_location": 0,
    }


def test_a_file_whose_calls_were_not_located_keeps_its_units(tmp_path):
    """A file that does not parse has no located call, so another tool's alert at the same call
    could sit in another unit: nothing in that file may be filtered."""
    profile = members._member(MEMBER)
    broken = SOURCE + "def broken(:\n"
    files = {APP: SOURCE, VIEWS: broken}
    findings = [f for f in _findings(profile) if f["reported_path"] in files]
    result, seen = members._scan(tmp_path, profile, FAMILY, files, findings)
    assert seen["steps"]["sink-locator"]["status"] == "partial"
    by_file = {
        (str(u["path"]), int(u["reported_region"]["startLine"]), tuple(u["tools"])): a
        for u in result.units
        for a in result.assessments
        if a["unit_id"] == u["unit_id"]
    }
    # The same refuted flow: filtered in the file that parsed, kept in the one that did not.
    assert by_file[(APP, 8, ("codeql",))]["disposition"] == "filtered"
    kept = by_file[(VIEWS, 8, ("codeql",))]
    assert kept["disposition"] == "review"
    assert CALLS_NOT_LOCATED in kept["adjudication"]["kept_because"]
    assert result.locator_version == "path-call-site-v1"


def test_an_incomplete_run_filters_nothing(tmp_path):
    profile = members._member(MEMBER)
    result, _ = members._scan(
        tmp_path, profile, FAMILY, SCANNED, _findings(profile), status="partial"
    )
    assert {a["disposition"] for a in result.assessments} <= {"review", "out_of_scope"}
    assert not [a for a in result.assessments if a["priority"] == "P4"]


# --- Through the scan task, the database and the API --------------------------------------------


@dataclasses.dataclass
class BarrierTools(composite_test.PythonFamilyTools):
    """The tools of the composite test; the CWE-22 member's passes report this file's alerts."""

    def _alerts(self, name: str) -> list[Any] | None:
        tool, _, family = name.partition("-")
        if family != FAMILY:
            return super()._alerts(name)
        picked = [f for f in _findings(members._member(MEMBER)) if f["tool"] == tool]
        return [{**finding, "raw_id": f"{name}:0:{index}"} for index, finding in enumerate(picked)]

    def analyze(self, **kwargs: Any) -> tuple[Any, list[Any], bool]:
        if kwargs["name"] == f"codeql-{FAMILY}" and list(kwargs["queries"]) == QUERIES:
            assert kwargs["query_pack"].as_posix().endswith(PACK)
            return self._passed(kwargs["name"], kwargs)
        return super().analyze(**kwargs)


@pytest.fixture
def experimental(monkeypatch: pytest.MonkeyPatch) -> Settings:
    settings = get_settings()
    extended = settings.model_copy(
        update={
            "scan_profiles": {
                **settings.scan_profiles,
                COMPOSITE: f"profiles/{COMPOSITE}/profile.json",
            }
        }
    )
    monkeypatch.setattr(scan_task, "get_settings", lambda: extended)
    return extended


@pytest.mark.usefixtures("no_object_store", "experimental")
def test_the_composite_stores_the_filtered_and_the_kept_units(
    client: TestClient, engine: Engine, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(
        composite_test, "SCANNED", {**FILES, **SCANNED, "views2.py": members.XSS_SOURCE}
    )
    monkeypatch.setattr(composite_test, "XSS_FILE", "views2.py")
    monkeypatch.setattr(
        composite_test,
        "PythonFamilyTools",
        lambda **options: BarrierTools(**options),
    )
    scan_id = composite_test._scan(engine, COMPOSITE)
    read = client.get(f"/api/v1/scans/{scan_id}").json()
    assert read["status"] == "completed"
    entry = composite_test._family(read, FAMILY)
    # Per file: line 8 and line 12. Filtered: paths.py and tests/ (line 8). Out of scope: the
    # kept unit of tests/. Under review: line 12 of two files, line 8 of views.py, the tar slip.
    assert (entry["filtered"], entry["out_of_scope"], entry["review"]) == (2, 1, 4)
    units = [
        unit for unit in composite_test._units(client, scan_id) if unit["analysis_family"] == FAMILY
    ]
    assert Counter(unit["disposition"] for unit in units) == {
        "review": 4,
        "filtered": 2,
        "out_of_scope": 1,
    }
    filtered = [unit for unit in units if unit["disposition"] == "filtered"]
    assert sorted(unit["path"] for unit in filtered) == sorted([APP, TEST_FILE])
    detail = client.get(f"/api/v1/scans/{scan_id}/units/{filtered[0]['id']}").json()
    assert detail["decision_id"] == HIDDEN
    assert detail["filter_rule"] == "G1_CODEQL_SAFETY_EVIDENCE"
    kept = next(unit for unit in units if unit["path"] == VIEWS and len(unit["tools"]) == 2)
    kept_detail = client.get(f"/api/v1/scans/{scan_id}/units/{kept['id']}").json()
    assert kept_detail["decision_id"] == UNIT_KEPT
    assert client.get(f"/api/v1/scans/{scan_id}/report.sarif").status_code == 200
