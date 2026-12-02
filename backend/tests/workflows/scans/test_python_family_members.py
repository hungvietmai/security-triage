"""The Python members of CWE-22 and CWE-79 (path-traversal-v0.6, cross-site-scripting-py-v0.1).

Stage 1 of docs/plans/pipeline-py.md: CodeQL, Semgrep and Bandit, merged at a located call of the
family, test code left out of the review list, nothing filtered. The sources are synthetic test
data and the tools are scripted at their boundary (`run_pipeline_fn`); the locator, the merge, the
review scope and the profile loader are the real code.

What must hold: the members and the experimental composite multi-cwe-v0.29 load and pin what the
design says; alerts of several tools become one unit only inside one located call of the family;
an alert outside any located call stays a unit of its own tool; units in test code leave the
review list; nothing is filtered; the composite stays within the task's soft time limit.
"""

import json
from typing import Any

import pytest

from app.core.config import get_settings
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import (
    CompositeProfile,
    DetectionProfile,
    load_any_profile,
    load_member_profile,
)
from app.workflows.scans import task as scan_task
from app.workflows.scans.detection import (
    DETECTION_UNIT_VERSION_V2,
    KEPT_DECISION,
    LOCATION_SINK_KIND,
    scan_language_detection,
)
from app.workflows.scans.families import members_of
from tests.workflows.scans.test_composite_scan import _never_invoked
from tests.workflows.scans.test_families import SNAPSHOT, STEP, _finding, _workspace

PATH_MEMBER = "path-traversal-v0.6"
XSS_MEMBER = "cross-site-scripting-py-v0.1"
COMPOSITE = "multi-cwe-v0.29"
SCAN_MODE = "multi-cwe-v0.26"

# Line 8: three tools meet at one open(...) call. Line 12: CodeQL alone inside send_file(...).
# Lines 15-17: a Semgrep rule that reports a whole function, so no located call contains it.
PATH_SOURCE = (
    "import os\n"
    "from flask import request, send_file\n"
    "\n"
    'BASE = "/srv"\n'
    "\n"
    "def read():\n"
    '    name = request.args["n"]\n'
    "    return open(os.path.join(BASE, name)).read()\n"
    "\n"
    "\n"
    "def send():\n"
    '    return send_file(request.args["p"])\n'
    "\n"
    "\n"
    "def join(request):\n"
    '    path = os.path.join(BASE, request.GET["n"])\n'
    "    return path\n"
)
# Line 6: three tools at one Markup(...) call, imported under another name. Line 10: one tool at
# make_response(...). Line 14: two tools at a returned string, which is not a call.
XSS_SOURCE = (
    "from flask import make_response, request\n"
    "from markupsafe import Markup as M\n"
    "\n"
    "\n"
    "def a():\n"
    '    return M("<i>" + request.args["n"] + "</i>")\n'
    "\n"
    "\n"
    "def b():\n"
    '    return make_response("<b>fixed</b>")\n'
    "\n"
    "\n"
    "def c():\n"
    '    return "<h1>%s</h1>" % request.args["n"]\n'
)
TEST_FILE = "tests/test_app.py"


def _member(profile_id: str) -> DetectionProfile:
    settings = get_settings()
    profile = load_member_profile(settings.triage_root, f"profiles/{profile_id}/profile.json")
    assert isinstance(profile, DetectionProfile)
    return profile


def _composite(profile_id: str) -> CompositeProfile:
    settings = get_settings()
    profile = load_any_profile(settings.triage_root, f"profiles/{profile_id}/profile.json")
    assert isinstance(profile, CompositeProfile)
    return profile


def _region(source: str, line: int, text: str) -> dict[str, Any]:
    column = source.splitlines()[line - 1].index(text) + 1
    return {
        "startLine": line,
        "startColumn": column,
        "endLine": line,
        "endColumn": column + len(text),
    }


def _staged(profile: DetectionProfile, family: str, rule_id: str, folder: str) -> str:
    """The rule ID Semgrep reports for the pinned rule file under `folder` (see passes.py)."""
    rules = profile.configs["python"]["semgrep_rules"]
    index = next(
        i for i, rule in enumerate(rules) if rule["rule_id"] == rule_id and folder in rule["path"]
    )
    return f"tmp.work.python.semgrep-{family}-rules.r{index:02d}.{rule_id}"


def _at(path: str, raw_id: str, tool: str, rule: str, region: dict[str, Any], cwes: list[str]):
    finding = _finding(raw_id, tool, rule, region, cwes)
    finding["reported_path"] = path
    return finding


def _scan(
    tmp_path,
    profile: DetectionProfile,
    family: str,
    files: dict[str, str],
    findings,
    status: str = "completed",
):
    seen: dict[str, Any] = {}

    def pipeline(**kwargs: Any) -> PipelineResult:
        seen.update(kwargs)
        return PipelineResult(
            status=status,  # type: ignore[arg-type]
            steps={tool: dict(STEP) for tool in kwargs["scanners"]},  # type: ignore[misc]
            findings=list(findings),
            codeql_query_files=kwargs["codeql_query_sha256"],
            codeql_pack_manifest=None,
        )

    source, output = _workspace(tmp_path, family, {k: v for k, v in files.items() if "/" not in k})
    for relative, text in files.items():
        if "/" in relative:
            (source / relative).parent.mkdir(parents=True, exist_ok=True)
            (source / relative).write_text(text, encoding="utf-8", newline="")
    result = scan_language_detection(
        "python",
        profile=profile,
        family=family,
        settings=get_settings(),
        source=source,
        output=output,
        snapshot_sha256=SNAPSHOT,
        run_pipeline_fn=pipeline,
        invoke_fn=_never_invoked,
        files=list(files),
    )
    # The locator's step is part of the run record the entry point writes.
    seen["steps"] = json.loads((output / "run.json").read_text(encoding="utf-8"))["steps"]
    return result, seen


def _by_place(result) -> dict[tuple[str, int, tuple[str, ...]], tuple[Any, Any]]:
    assessments = {a["unit_id"]: a for a in result.assessments}
    return {
        (u["path"], u["reported_region"]["startLine"], tuple(u["tools"])): (
            u,
            assessments[u["unit_id"]],
        )
        for u in result.units
    }


# --- Manifests --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("profile_id", "units", "cwe", "semgrep", "bandit", "codeql"),
    [
        (PATH_MEMBER, "path-call-site-v1", "CWE-22", 5, ["B202"], 2),
        (
            XSS_MEMBER,
            "html-call-site-v1",
            "CWE-79",
            23,
            ["B308", "B701", "B702", "B703", "B704"],
            2,
        ),
    ],
)
def test_a_member_pins_the_selected_rules_and_declares_merge_and_scope(
    profile_id: str, units: str, cwe: str, semgrep: int, bandit: list[str], codeql: int
):
    profile = _member(profile_id)
    assert (profile.unit_merge, profile.priority, profile.evidence) == (units, "U", None)
    assert list(profile.configs) == ["python"]
    config = profile.configs["python"]
    assert config["scanners"] == ["semgrep", "bandit", "codeql"]
    assert len(config["semgrep_rules"]) == semgrep
    assert config["bandit"]["rules"] == bandit
    assert config["bandit"]["report"] == "json-to-sarif-v1"
    assert len(config["codeql_queries"]) == codeql
    assert config["review_scope"] == "review-scope-v1"
    assert config["semgrep_target_selection"] == "worker-controlled-v1"
    # Every pinned rule, test and query maps to the family's CWE and to nothing else.
    assert len(profile.rules["python"]) == semgrep + len(bandit) + codeql
    assert {tuple(cwes) for cwes in profile.rules["python"].values()} == {(cwe,)}
    # Two upstream files may share a short rule ID; the canonical IDs keep them apart.
    canonical = [rule["canonical_rule_id"] for rule in config["semgrep_rules"]]
    assert len(set(canonical)) == semgrep


def test_the_composite_is_the_scan_mode_with_the_two_python_members():
    mine, theirs = _composite(COMPOSITE), _composite(SCAN_MODE)
    assert mine.composition == theirs.composition
    members_of(mine)  # raises when a family, a profile or the composition is not accepted
    ours = [(family, m.profile_id, m.manifest_sha256) for family, m in mine.members]
    base = [(family, m.profile_id, m.manifest_sha256) for family, m in theirs.members]
    added = [entry for entry in ours if entry not in base]
    removed = [entry for entry in base if entry not in ours]
    assert [(family, profile_id) for family, profile_id, _ in added] == [
        ("path-traversal", PATH_MEMBER),
        ("cross-site-scripting", XSS_MEMBER),
    ]
    assert [(family, profile_id) for family, profile_id, _ in removed] == [
        ("path-traversal", "path-traversal-v0.5")
    ]
    # Each new member adds three passes of 500 s; the replaced member had one pass of 1200 s.
    worst = scan_task.worst_case_seconds(mine)
    assert worst == scan_task.worst_case_seconds(theirs) + 2 * 3 * 500 - 1200
    assert worst <= scan_task.SOFT_TIME_LIMIT


def test_the_new_members_are_not_registered_as_scan_profiles():
    """Experimental until measured: the API, the form and the worker image do not name them."""
    registered = get_settings().scan_profiles
    assert not {PATH_MEMBER, XSS_MEMBER, COMPOSITE} & set(registered)


# --- CWE-22 -----------------------------------------------------------------------------------


def _path_findings(profile: DetectionProfile, path: str = "app.py") -> list[Any]:
    family = "path-traversal"
    opened = _region(PATH_SOURCE, 8, "open(os.path.join(BASE, name))")
    joined = _region(PATH_SOURCE, 8, "os.path.join(BASE, name)")
    sent = _region(PATH_SOURCE, 12, 'request.args["p"]')
    function = {"startLine": 15, "startColumn": 1, "endLine": 17, "endColumn": 16}
    semgrep_open = _staged(profile, family, "path-traversal-open", "/flask/")
    semgrep_join = _staged(profile, family, "path-traversal-join", "/django/")
    return [
        _at(path, f"codeql:{path}:0", "codeql", "py/path-injection", joined, ["cwe-022"]),
        _at(path, f"semgrep:{path}:0", "semgrep", semgrep_open, opened, ["CWE-22"]),
        _at(path, f"codeql:{path}:1", "codeql", "py/path-injection", sent, ["cwe-022"]),
        _at(path, f"semgrep:{path}:1", "semgrep", semgrep_join, function, ["CWE-22"]),
    ]


def test_path_alerts_merge_at_the_file_access_call_not_at_the_path_building_call(tmp_path):
    profile = _member(PATH_MEMBER)
    result, seen = _scan(
        tmp_path, profile, "path-traversal", {"app.py": PATH_SOURCE}, _path_findings(profile)
    )
    assert seen["scanners"] == ["semgrep", "bandit", "codeql"]
    assert seen["bandit"]["rules"] == ["B202"]
    assert seen["codeql_queries"] == [
        "Security/CWE-022/PathInjection.ql",
        "Security/CWE-022/TarSlip.ql",
    ]
    assert result.unit_version == DETECTION_UNIT_VERSION_V2
    places = _by_place(result)
    assert set(places) == {
        ("app.py", 8, ("codeql", "semgrep")),
        ("app.py", 12, ("codeql",)),
        ("app.py", 15, ("semgrep",)),
    }
    unit, assessment = places[("app.py", 8, ("codeql", "semgrep"))]
    # CodeQL reports the path argument, itself a call; the unit is the open(...) call around it.
    assert (unit["sink_kind"], unit["callee"], unit["mapping_status"]) == (
        "file-access-call",
        "open",
        "mapped",
    )
    assert unit["sink_span"] == _region(PATH_SOURCE, 8, "open(os.path.join(BASE, name))")
    assert assessment["predicate_values"]["located_file_call"] is True
    assert "located_sql_call" not in assessment["predicate_values"]
    assert "path traversal tại lời gọi truy cập tệp" in assessment["reason"]
    assert [e["mapped_cwes"] for e in assessment["finding_evidence"]] == [["CWE-22"]] * 2
    unit, assessment = places[("app.py", 12, ("codeql",))]
    assert (unit["sink_kind"], unit["callee"]) == ("file-access-call", "send_file")
    unit, assessment = places[("app.py", 15, ("semgrep",))]
    assert (unit["sink_kind"], unit["callee"], unit["mapping_status"]) == (
        LOCATION_SINK_KIND,
        None,
        "unmapped",
    )
    assert assessment["predicate_values"]["located_file_call"] is False
    assert "Không xác định được một lời gọi truy cập tệp" in assessment["reason"]
    # Stage 1 detects and keeps: every unit is under review at U, decided by nothing but K10.
    assert {a["disposition"] for a in result.assessments} == {"review"}
    assert {(a["priority"], a["decision_id"]) for a in result.assessments} == {("U", KEPT_DECISION)}
    assert seen["steps"]["sink-locator"]["status"] == "completed"


def test_path_units_in_test_code_leave_the_review_list_and_are_not_filtered(tmp_path):
    profile = _member(PATH_MEMBER)
    files = {"app.py": PATH_SOURCE, TEST_FILE: PATH_SOURCE}
    findings = _path_findings(profile) + _path_findings(profile, TEST_FILE)
    result, _ = _scan(tmp_path, profile, "path-traversal", files, findings)
    by_path: dict[str, set[str]] = {}
    for unit in result.units:
        assessment = next(a for a in result.assessments if a["unit_id"] == unit["unit_id"])
        by_path.setdefault(str(unit["path"]), set()).add(assessment["disposition"])
    assert by_path == {"app.py": {"review"}, TEST_FILE: {"out_of_scope"}}
    outside = [a for a in result.assessments if a["disposition"] == "out_of_scope"]
    assert len(outside) == 3
    assert {a["decision_id"] for a in outside} == {"S1_OUTSIDE_REVIEW_SCOPE"}


# --- CWE-79 -----------------------------------------------------------------------------------


def _xss_findings(profile: DetectionProfile, path: str = "app.py") -> list[Any]:
    family = "cross-site-scripting"
    markup = _region(XSS_SOURCE, 6, 'M("<i>" + request.args["n"] + "</i>")')
    response = _region(XSS_SOURCE, 10, 'make_response("<b>fixed</b>")')
    returned = _region(XSS_SOURCE, 14, '"<h1>%s</h1>" % request.args["n"]')
    statement = _region(XSS_SOURCE, 14, 'return "<h1>%s</h1>" % request.args["n"]')
    unescape = _staged(profile, family, "explicit-unescape-with-markup", "/flask/")
    unknown = _staged(profile, family, "make-response-with-unknown-content", "/flask/")
    direct = _staged(profile, family, "directly-returned-format-string", "/flask/")
    return [
        _at(path, "codeql:0", "codeql", "py/reflective-xss", markup, ["cwe-079"]),
        _at(path, "semgrep:0", "semgrep", unescape, markup, ["CWE-79"]),
        _at(path, "bandit:0", "bandit", "B704", markup, ["CWE-79"]),
        _at(path, "semgrep:1", "semgrep", unknown, response, ["CWE-79"]),
        _at(path, "codeql:1", "codeql", "py/reflective-xss", returned, ["cwe-079"]),
        _at(path, "semgrep:2", "semgrep", direct, statement, ["CWE-79"]),
        # Bandit labels this test CWE-94; the profile maps it to the family and keeps the label.
        _at(path, "bandit:1", "bandit", "B701", response, ["CWE-94"]),
    ]


def test_xss_alerts_merge_at_the_html_output_call_and_stay_apart_outside_one(tmp_path):
    profile = _member(XSS_MEMBER)
    result, seen = _scan(
        tmp_path, profile, "cross-site-scripting", {"app.py": XSS_SOURCE}, _xss_findings(profile)
    )
    assert seen["bandit"]["rules"] == ["B308", "B701", "B702", "B703", "B704"]
    assert seen["codeql_queries"] == [
        "Security/CWE-079/Jinja2WithoutEscaping.ql",
        "Security/CWE-079/ReflectedXss.ql",
    ]
    places = _by_place(result)
    assert set(places) == {
        ("app.py", 6, ("bandit", "codeql", "semgrep")),
        ("app.py", 10, ("bandit", "semgrep")),
        ("app.py", 14, ("codeql",)),
        ("app.py", 14, ("semgrep",)),
    }
    unit, assessment = places[("app.py", 6, ("bandit", "codeql", "semgrep"))]
    # `M` is markupsafe.Markup under another name: the locator resolves the import.
    assert (unit["sink_kind"], unit["callee"]) == ("html-output-call", "M")
    assert assessment["predicate_values"]["located_html_call"] is True
    assert "cross-site scripting tại lời gọi xuất HTML" in assessment["reason"]
    unit, assessment = places[("app.py", 10, ("bandit", "semgrep"))]
    assert unit["callee"] == "make_response"
    evidence = {e["rule_id"]: e for e in assessment["finding_evidence"]}
    assert evidence["B701"]["mapped_cwes"] == ["CWE-79"]
    assert evidence["B701"]["reported_cwes"] == ["CWE-94"]
    # A returned string is not a call: two tools at one line stay two units.
    for tools in (("codeql",), ("semgrep",)):
        unit, assessment = places[("app.py", 14, tools)]
        assert (unit["sink_kind"], unit["mapping_status"]) == (LOCATION_SINK_KIND, "unmapped")
        assert "Không xác định được một lời gọi xuất HTML" in assessment["reason"]
    assert {a["disposition"] for a in result.assessments} == {"review"}
    assert {(a["priority"], a["decision_id"]) for a in result.assessments} == {("U", KEPT_DECISION)}


def test_a_file_that_does_not_parse_leaves_its_alerts_unmerged_and_says_so(tmp_path):
    profile = _member(XSS_MEMBER)
    broken = XSS_SOURCE + "def broken(:\n"
    result, seen = _scan(
        tmp_path, profile, "cross-site-scripting", {"app.py": broken}, _xss_findings(profile)
    )
    assert seen["steps"]["sink-locator"]["status"] == "partial"
    assert {unit["sink_kind"] for unit in result.units} == {LOCATION_SINK_KIND}
    # One unit per reported location and tool: nothing is merged without a located call.
    assert len(result.units) == 7


def test_a_partial_detection_locator_names_the_files_it_could_not_parse(tmp_path):
    """Defect 4: the detection members' call locator records `unparsed_files` like the others.

    Without the list the policy step reads the file state of every unit of such a member as
    `unknown`. With it the state is `failed` for the named file and `analysed` for any other;
    a locator that completed (no unparsed file) is never partial, so no list is needed.
    """
    from types import SimpleNamespace

    from app.workflows.scans.policy_step import file_coverage

    profile = _member(XSS_MEMBER)
    broken = XSS_SOURCE + "def broken(:\n"
    result, seen = _scan(
        tmp_path, profile, "cross-site-scripting", {"app.py": broken}, _xss_findings(profile)
    )
    locator = seen["steps"]["sink-locator"]
    assert locator["status"] == "partial"
    assert locator["unparsed_files"] == ["app.py"]
    language: Any = SimpleNamespace(pipeline=SimpleNamespace(steps={"sink-locator": locator}))
    states = {"sink-locator": "partial"}
    assert file_coverage(states, {"path": "app.py"}, language, tmp_path, None) == (
        False,
        {"sink-locator": "failed"},
    )
    assert file_coverage(states, {"path": "other.py"}, language, tmp_path, None) == (
        True,
        {"sink-locator": "analysed"},
    )
    # A record without the list (an older run) stays unknown, never analysed.
    legacy: Any = SimpleNamespace(
        pipeline=SimpleNamespace(
            steps={"sink-locator": {k: v for k, v in locator.items() if k != "unparsed_files"}}
        )
    )
    assert file_coverage(states, {"path": "other.py"}, legacy, tmp_path, None) == (
        None,
        {"sink-locator": "unknown"},
    )
