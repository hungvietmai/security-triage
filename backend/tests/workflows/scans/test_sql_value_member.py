"""SQL value lists through real profiles, reconciliation and scope; tools are faked."""

import json
import os
import shutil
import tempfile
import time
import uuid
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.triage.models import LocationUnit, UnitAssessment
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import (
    DetectionProfile,
    ProfileError,
    load_any_profile,
    load_member_profile,
)
from app.triage import sql_value_combine, sql_value_lists, sql_value_origins, sql_value_types
from app.workflows.scans import detection, families
from app.workflows.scans.task import SOFT_TIME_LIMIT, worst_case_seconds
from scripts import check_worker
from tests.workflows.scans import test_sql_text_rule as g10
from tests.workflows.scans.test_families import SNAPSHOT, STEP, _finding
from tests.workflows.scans.test_scan_modes import LINE3, LITERAL5, no_object_store  # noqa: F401
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401
from tests.workflows.scans.test_sql_multitool import LINE4, LINE7

SOURCE = "def query(cur, n):\n    cur.execute('SELECT %d' % n)\n"
REGION = {"startLine": 2, "startColumn": 17, "endLine": 2, "endColumn": 32}
TEXT = "st/cwe-89-py/sql-text-not-data"
CALL = "st/cwe-89-py/sql-call-not-data"


def member(version="0.10") -> DetectionProfile:
    profile = load_member_profile(
        get_settings().triage_root, f"profiles/sql-injection-v{version}/profile.json"
    )
    assert isinstance(profile, DetectionProfile)
    return profile


def scan(
    tmp_path,
    *,
    version="0.10",
    tool="bandit",
    path="app.py",
    status="completed",
    evidence_status="completed",
    timeout=False,
    multiple=False,
    language="python",
    source_text=SOURCE,
    invoke_fn=None,
):
    profile = member(version)
    source, output = tmp_path / "source", tmp_path / "output"
    (source / path).parent.mkdir(parents=True)
    (source / path).write_text(source_text, encoding="utf-8")
    output.mkdir()
    rule = (
        "B608"
        if tool == "bandit"
        else next(r for r in profile.rules[language] if r.startswith(language + "."))
    )
    alert = _finding(f"{tool}-sql-injection:0:0", tool + "-sql-injection", rule, REGION, ["CWE-89"])
    alert["reported_path"] = path
    alert["raw_result"] = {
        "locations": [
            {"physicalLocation": {"region": {"snippet": {"text": "s" * 450}}}},
            {"physicalLocation": {"region": {"snippet": {"text": "second snippet"}}}},
        ]
    }
    evidence = _finding(
        "e:0:0", "codeql-evidence-sql-injection", TEXT if tool == "bandit" else CALL, REGION, []
    )
    evidence["reported_path"] = path
    found = [alert]
    evidence_found = [evidence]
    if multiple:
        (source / "other.py").write_text("cur.execute('SELECT 1')\n", encoding="utf-8")
        other = _finding(
            "bandit-sql-injection:0:1",
            "bandit-sql-injection",
            "B608",
            {
                "startLine": 1,
                "startColumn": 13,
                "endLine": 1,
                "endColumn": 23,
            },
            ["CWE-89"],
        )
        other["reported_path"] = "other.py"
        found.insert(0, other)
        other_evidence = _finding(
            "e:0:2", "codeql-evidence-sql-injection", TEXT, other["reported_region"], []
        )
        other_evidence["reported_path"] = "other.py"
        evidence_found.insert(0, other_evidence)

    def pipeline(**kwargs: Any) -> PipelineResult:
        control = _finding(
            "e:0:1", "codeql-evidence-sql-injection", "st/cwe-89-py/sql-text-examined", REGION, []
        )
        control["reported_path"] = path
        return PipelineResult(
            status=status,
            steps={"codeql-evidence": {"status": evidence_status}},
            findings=found,
            evidence_findings=[*evidence_found, control],
            codeql_query_files=None,
            codeql_pack_manifest=None,
        )

    def invoke(argv, cwd, logs, name, seconds, env=None):
        assert seconds <= 300
        assert env is not None
        assert not {key.upper() for key in env} & {
            "PYTHONPATH",
            "PYTHONHOME",
            "VIRTUAL_ENV",
            "CONDA_PREFIX",
            "CONDA_DEFAULT_ENV",
        }
        if timeout and "--version" not in argv:
            return {"status": "timeout", "exit_code": None}
        stdout = (
            "pyright 1.1.414" if "--version" in argv else json.dumps({"generalDiagnostics": []})
        )
        (logs / f"{name}.stdout.log").write_text(stdout, encoding="utf-8")
        return {"status": "completed", "exit_code": 0}

    return detection.scan_language_detection(
        language,
        profile=profile,
        family="sql-injection",
        settings=get_settings(),
        source=source,
        output=output,
        snapshot_sha256=SNAPSHOT,
        run_pipeline_fn=pipeline,
        invoke_fn=invoke_fn or invoke,
        files=[path],
    )


def test_profile_v010_loads():
    profile = member()
    assert profile.evidence is None
    assert profile.value_evidence is not None
    assert profile.value_evidence.rule == "L1_SQL_VALUES_NOT_DATA"
    assert profile.value_evidence.review_list == "bandit-base-list-v1"
    assert profile.configs == member("0.9").configs


def test_profile_rejects_both_evidence_blocks(tmp_path):
    root = get_settings().triage_root
    raw = json.loads(
        (root / "profiles/sql-injection-v0.10/profile.json").read_text(encoding="utf-8")
    )
    for path in raw["files"]:
        dest = tmp_path / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / path, dest)
    raw["evidence"] = {"rule": "G10_SQL_TEXT_NOT_DATA"}
    (tmp_path / "profile.json").write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ProfileError, match="both"):
        load_member_profile(tmp_path, "profile.json")


def test_v09_still_runs_g10(tmp_path):
    result = scan(tmp_path, version="0.9")
    assert result.assessments[0]["adjudication"]["rule"] == "G10_SQL_TEXT_NOT_DATA"
    assert "review_list" not in result.assessments[0]


def test_v010_never_runs_g10(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("v0.10 reached G10")

    monkeypatch.setattr(detection, "adjudicate_sql_texts", forbidden)
    assert scan(tmp_path).assessments[0]["disposition"] == "review"


def test_d_unit_goes_to_reference_first(tmp_path, monkeypatch):
    for key in ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV", "CONDA_PREFIX", "CONDA_DEFAULT_ENV"):
        monkeypatch.setenv(key, "must-be-dropped")
    assessment = scan(tmp_path).assessments[0]
    assert assessment["disposition"] == "review"
    assert assessment["review_list"]["list"] == "reference"
    assert assessment["review_list"]["reason"] == "values_not_data_proven"
    proof = assessment["adjudication"]["values"]
    assert proof["rule"] == "L1_SQL_VALUES_NOT_DATA"
    assert proof["alerts"][0]["C"] is True
    assert proof["alerts"][0]["A"] is True
    spec = member().value_evidence
    assert spec is not None
    assert proof["query_sha256"] == spec.queries
    assert proof["versions"] == {
        "origins": "v2.3",
        "types": spec.pyright_version,
        "evidence": spec.version,
        "combine_source_sha256": "63ab399d032aa9b131db2f65521726e45cf1c227f974a37b93f23e878fef060f",
        "origins_source_sha256": "ab6c836104f3bb343408f1a055b70042f83e52852f9ff5d0a27470f985dddafa",
        "types_source_sha256": "20daf2a3b90814d35804f2c5164f81d40ee2691499f9bb1717ce74f3e807f8f1",
    }


def test_semgrep_only_unit_is_reference(tmp_path):
    assessment = scan(tmp_path, tool="semgrep", evidence_status="failed").assessments[0]
    assert assessment["review_list"] == {
        "version": "bandit-base-list-v1",
        "list": "reference",
        "reason": "semgrep_only",
    }


def test_bandit_unit_is_review(tmp_path):
    assessment = scan(tmp_path, evidence_status="failed").assessments[0]
    assert assessment["review_list"]["list"] == "review"
    assert assessment["review_list"]["reason"] is None


def test_out_of_scope_unit_has_no_list_entry(tmp_path):
    assessment = scan(tmp_path, tool="semgrep", path="tests/test_app.py").assessments[0]
    assert assessment["disposition"] == "out_of_scope"
    assert "review_list" not in assessment


def test_javascript_units_have_no_list_entry(tmp_path):
    result = scan(tmp_path, tool="semgrep", language="javascript", path="app.js")
    assert result.assessments
    assert "review_list" not in result.assessments[0]


def test_pyright_timeout_gives_empty_d(tmp_path):
    result = scan(tmp_path, timeout=True, multiple=True)
    assert len(result.assessments) == 2
    assert all(row["review_list"]["list"] == "review" for row in result.assessments)
    assert all("values" not in row.get("adjudication", {}) for row in result.assessments)
    assert result.pipeline.steps["sql-values"]["error"] == "pyright_failed"


def test_incomplete_run_gives_empty_d(tmp_path):
    result = scan(tmp_path, status="partial")
    assert result.assessments[0]["review_list"]["list"] == "review"
    assert result.pipeline.steps["sql-values"]["error"] == "run_incomplete"
    assert result.assessments[0]["adjudication"]["values_step"]["reason"] == "run_incomplete"
    assert "values" not in result.assessments[0]["adjudication"]


@pytest.mark.parametrize("evidence_status", ["failed", "partial", "timeout"])
def test_evidence_step_failed_gives_empty_d(tmp_path, evidence_status):
    result = scan(tmp_path, evidence_status=evidence_status, multiple=True)
    assert result.pipeline.steps["sql-values"] == {
        "status": "failed",
        "error": "evidence_step_failed",
    }
    assert len(result.assessments) == 2
    for row in result.assessments:
        assert row["review_list"]["list"] == "review"
        assert row["adjudication"]["values_step"]["reason"] == "evidence_step_failed"
        assert "values" not in row["adjudication"]


def test_pyright_missing_gives_empty_d(tmp_path):
    def missing(*args, **kwargs):
        return {"status": "failed", "exit_code": None}

    result = scan(tmp_path, invoke_fn=missing, multiple=True)
    assert result.pipeline.status == "completed"
    assert result.pipeline.steps["sql-values"] == {"status": "failed", "error": "pyright_failed"}
    assert len(result.assessments) == 2
    for row in result.assessments:
        assert row["review_list"]["list"] == "review"
        assert "values" not in row["adjudication"]


@pytest.mark.parametrize("stage", ["classifier", "pyright", "combine"])
def test_soft_time_limit_is_not_swallowed(tmp_path, monkeypatch, stage):
    class FakeSoftTimeLimitExceeded(Exception):
        pass

    def interrupted(*args, **kwargs):
        raise FakeSoftTimeLimitExceeded("soft limit")

    # Detection supplies this exception in values_step's reraise tuple.
    monkeypatch.setattr(detection, "SoftTimeLimitExceeded", FakeSoftTimeLimitExceeded)
    if stage == "classifier":
        monkeypatch.setattr(sql_value_origins, "classify", interrupted)
    elif stage == "combine":
        monkeypatch.setattr(sql_value_combine, "combine", interrupted)
    with pytest.raises(FakeSoftTimeLimitExceeded, match="soft limit"):
        scan(tmp_path, invoke_fn=interrupted if stage == "pyright" else None)


def test_failed_run_matches_v07_hold(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("failed run reached the values or list step")

    monkeypatch.setattr(detection, "values_step", forbidden)
    monkeypatch.setattr(detection, "split_bandit_base", forbidden)
    results = [
        scan(tmp_path / version, version=version, status="failed", multiple=True)
        for version in ("0.7", "0.10")
    ]
    for result in results:
        assert not result.units
        assert not result.assessments
        assert "sql-values" not in result.pipeline.steps
    old, new = [families.hold_unranked(result, family="sql-injection") for result in results]
    assert new.units == old.units
    assert new.assessments == old.assessments
    assert len(new.assessments) == 2
    for row in new.assessments:
        assert row["decision_id"] == families.NOT_RANKED_DECISION
        assert row["priority"] == "U"
        assert "review_list" not in row


@pytest.mark.parametrize("version_seconds", [7, 300])
def test_pyright_budget_starts_at_first_call(tmp_path, monkeypatch, version_seconds):
    now = 0.0
    budgets = []
    classify = sql_value_origins.classify
    mirror = sql_value_types.mirror_python

    def slow_classify(*args):
        nonlocal now
        now += 600
        return classify(*args)

    def slow_mirror(*args):
        nonlocal now
        now += 600
        return mirror(*args)

    def invoke(argv, cwd, logs, name, seconds, env=None):
        nonlocal now
        budgets.append(seconds)
        now += version_seconds if "--version" in argv else 7
        stdout = "pyright 1.1.414" if "--version" in argv else '{"generalDiagnostics": []}'
        (logs / f"{name}.stdout.log").write_text(stdout, encoding="utf-8")
        return {"status": "completed", "exit_code": 0}

    monkeypatch.setattr(time, "monotonic", lambda: now)
    monkeypatch.setattr(sql_value_origins, "classify", slow_classify)
    monkeypatch.setattr(sql_value_types, "mirror_python", slow_mirror)
    result = scan(tmp_path, invoke_fn=invoke)
    if version_seconds == 300:
        assert budgets == [300]
        assert result.pipeline.steps["sql-values"]["error"] == "pyright_failed"
        assert result.assessments[0]["review_list"]["list"] == "review"
        assert "values" not in result.assessments[0]["adjudication"]
        return
    assert result.pipeline.steps["sql-values"]["status"] == "completed"
    assert budgets == [300, 293]
    assert result.assessments[0]["review_list"]["reason"] == "values_not_data_proven"


def test_pyright_drops_lowercase_pythonpath(tmp_path, monkeypatch):
    # Windows normalizes real environment keys; use a mapping to preserve the casing.
    monkeypatch.setattr(os, "environ", {"pythonpath": "must-be-dropped", "PATH": "keep"})
    result = scan(tmp_path)
    assert result.pipeline.steps["sql-values"]["status"] == "completed"


def test_composite_v031_worst_case():
    root = get_settings().triage_root
    profiles = [
        load_any_profile(root, f"profiles/multi-cwe-v{v}/profile.json") for v in ("0.31", "0.27")
    ]
    assert (
        worst_case_seconds(profiles[0])
        == worst_case_seconds(profiles[1]) + 180 + 300
        < SOFT_TIME_LIMIT
    )
    assert SOFT_TIME_LIMIT == 16200


def test_classifier_exception_keeps_lists_and_empty_d(tmp_path, monkeypatch):
    def broken(*args):
        raise ValueError("classifier unavailable")

    monkeypatch.setattr(sql_value_origins, "classify", broken)
    result = scan(tmp_path)
    assessment = result.assessments[0]
    assert assessment["review_list"]["list"] == "review"
    assert assessment["adjudication"]["values_step"]["reason"] == "classifier_failed"
    assert "values" not in assessment["adjudication"]


def test_projection_preserves_measured_unlocated_span_and_first_snippet(tmp_path, monkeypatch):
    classify = sql_value_origins.classify
    projected = []

    def capture(units, root):
        projected.extend(units)
        return classify(units, root)

    monkeypatch.setattr(sql_value_origins, "classify", capture)
    result = scan(tmp_path, source_text="# builder\nquery = 'SELECT %d' % n\n")
    assert result.units[0]["sink_kind"] == "reported-location"
    assert projected[0]["sink_span"] is None
    assert projected[0]["alerts"][0]["snippet"] == "s" * 400
    assert projected[0]["alerts"][0]["tool"] == "bandit"
    assert projected[0]["alerts"][0]["region"] == REGION


def test_projection_callee_is_none_for_located_unit(tmp_path, monkeypatch):
    classify = sql_value_origins.classify
    projected = []

    def capture(units, root):
        projected.extend(units)
        return classify(units, root)

    monkeypatch.setattr(sql_value_origins, "classify", capture)
    result = scan(tmp_path)
    assert result.units[0]["callee"] == "cur.execute"
    assert projected[0]["sink_span"] is not None
    assert projected[0]["callee"] is None


def test_projection_keeps_only_sql_passes(tmp_path):
    result = scan(tmp_path)
    unit = result.units[0]
    findings = list(result.pipeline.findings)
    for tool_pass in (
        "semgrep-sql-injection",
        "codeql-sql-injection",
        "bandit-other",
        "semgrep-other",
        "codeql-evidence-sql-injection",
        "bandit",
    ):
        alert = _finding(tool_pass + ":0:0", "bandit", "rule", REGION, ["CWE-89"])
        unit["raw_finding_ids"].append(alert["raw_id"])
        findings.append(alert)
    projected = sql_value_lists._project(result.units, findings, tmp_path / "source")
    assert [(alert["raw_id"], alert["tool"]) for alert in projected[0]["alerts"]] == [
        ("bandit-sql-injection:0:0", "bandit"),
        ("semgrep-sql-injection:0:0", "semgrep"),
        ("codeql-sql-injection:0:0", "codeql"),
    ]
    unit["raw_finding_ids"] = ["bandit-other:0:0"]
    with pytest.raises(ValueError, match="no alerts"):
        sql_value_lists._project(result.units, findings, tmp_path / "source")


@pytest.mark.parametrize(
    "actual,status",
    [("pyright 1.1.414", "completed"), ("pyright 1.1.413", "completed"), ("", "timeout")],
)
def test_worker_checks_pyright_version(tmp_path, monkeypatch, actual, status):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    def invoke(argv, cwd, output, name, timeout):
        assert list(argv) == ["pyright", "--version"]
        (output / f"{name}.stdout.log").write_text(actual, encoding="utf-8")
        return {"status": status}

    def version(*args, **kwargs):
        pass

    kwargs: dict[str, Any] = {
        "tool_version_fn": version,
        "which_fn": lambda _: None,
        "invoke_fn": invoke,
    }
    if actual == "pyright 1.1.414" and status == "completed":
        assert actual in check_worker.check(
            get_settings().triage_root, "profiles/multi-cwe-v0.31/profile.json", **kwargs
        )
    else:
        with pytest.raises(ProfileError, match="pyright"):
            check_worker.check(
                get_settings().triage_root, "profiles/multi-cwe-v0.31/profile.json", **kwargs
            )


@pytest.mark.usefixtures("no_object_store", "standard_pack")
@pytest.mark.parametrize("pyright_failed", [False, True])
def test_composite_v031_runs_value_pack_and_persists_lists(
    client, engine, monkeypatch, pyright_failed
):
    class ValueTools(g10.TextTools):
        def analyze(self, **kwargs: Any):
            if kwargs["name"] != g10.EVIDENCE_PASS:
                return super().analyze(**kwargs)
            assert kwargs["query_pack"].name == "sql-text-evidence-py-v0.2"
            assert len(kwargs["queries"]) == 4
            assert kwargs["timeout_seconds"] == 180
            found = [
                g10._at(path, f"e:0:{i}", kwargs["name"], TEXT, 3)
                for i, path in enumerate((g10.STORE, g10.TEST_STORE))
            ]
            (kwargs["output"] / f"{kwargs['name']}.sarif").write_text(
                '{"runs": []}', encoding="utf-8"
            )
            return {**STEP}, found, True

    def invoke(argv, cwd, output, name, timeout, env=None):
        if pyright_failed:
            return {"status": "failed", "exit_code": None}
        stdout = "pyright 1.1.414" if "--version" in argv else '{"generalDiagnostics": []}'
        (output / f"{name}.stdout.log").write_text(stdout, encoding="utf-8")
        return {"status": "completed", "exit_code": 0}

    monkeypatch.setattr(g10, "_never_invoked", invoke)
    tools = ValueTools(bandit_regions=(LINE4, LITERAL5, LINE7, LINE3))
    scan_id = g10._scan(engine, "multi-cwe-v0.31", tools)
    read = client.get(f"/api/v1/scans/{scan_id}").json()
    assert read["status"] == "completed", json.dumps(read, indent=2)
    family = next(f for f in read["families"] if f["family"] == "sql-injection")
    (run,) = family["runs"]
    assert run["evidence_steps"] == {
        "codeql-evidence-sql-injection": "completed",
        "sql-values": "failed: pyright_failed" if pyright_failed else "completed",
    }
    with Session(engine) as session:
        rows = session.execute(
            select(LocationUnit, UnitAssessment)
            .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
            .where(
                LocationUnit.scan_id == uuid.UUID(scan_id),
                LocationUnit.analysis_family == "sql-injection",
            )
        ).all()
        assert rows
        for unit, assessment in rows:
            evidence = assessment.evidence
            assert assessment.disposition != "filtered"
            if unit.path == g10.STORE and unit.start_line == 3:
                if pyright_failed:
                    assert evidence["review_list"]["list"] == "review"
                    assert "values" not in evidence["adjudication"]
                else:
                    assert evidence["review_list"]["reason"] == "values_not_data_proven"
                    assert evidence["adjudication"]["values"]["alerts"][0]["C"] is True
            if unit.path == g10.TEST_STORE:
                assert assessment.disposition == "out_of_scope"
                assert "review_list" not in evidence
