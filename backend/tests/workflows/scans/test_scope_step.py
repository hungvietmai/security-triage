"""The scope step every caller of scan_language goes through: what it returns and what it writes."""

import json
from pathlib import Path
from typing import Any

from app.core.config import get_settings
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import ScanProfile, load_profile
from app.workflows.scans.results import LanguageResult
from app.workflows.scans.scope_step import apply_member_review_scope, scope_and_store

SCOPED, UNSCOPED = "command-injection-v0.9", "command-injection-v0.7"


def _profile(profile_id: str) -> ScanProfile:
    settings = get_settings()
    return load_profile(settings.triage_root, settings.scan_profiles[profile_id])


def _result(*paths: str) -> LanguageResult:
    units: list[Any] = [{"unit_id": f"u{n}", "path": path} for n, path in enumerate(paths)]
    assessments = [
        {
            "unit_id": unit["unit_id"],
            "priority": "P3",
            "disposition": "review",
            "decision_id": "D40_REVIEW",
            "matched_conditions": [],
            "reason": "kept",
        }
        for unit in units
    ]
    pipeline = PipelineResult(
        status="completed",
        steps={},
        findings=[],
        codeql_query_files=None,
        codeql_pack_manifest=None,
    )
    return LanguageResult(
        language="python", pipeline=pipeline, tool_versions={}, units=units, assessments=assessments
    )


def test_a_profile_without_a_scope_gets_the_same_object_and_no_file(tmp_path: Path):
    result = _result("pkg/run.py", "tests/test_run.py")
    profile = _profile(UNSCOPED)
    assert scope_and_store(result, profile, language="python", folder=tmp_path) is result
    assert apply_member_review_scope(result, profile, language="python") is result
    assert not list(tmp_path.iterdir())


def test_a_scoped_profile_with_nothing_in_test_code_changes_nothing(tmp_path: Path):
    result = _result("pkg/run.py", "pkg/build.py")
    assert scope_and_store(result, _profile(SCOPED), language="python", folder=tmp_path) is result
    assert not list(tmp_path.iterdir())
    empty = _result()
    assert scope_and_store(empty, _profile(SCOPED), language="python", folder=tmp_path) is empty


def test_a_moved_unit_is_returned_and_written(tmp_path: Path):
    result = _result("pkg/run.py", "tests/test_run.py")
    scoped = scope_and_store(result, _profile(SCOPED), language="python", folder=tmp_path)
    assert scoped is not result and scoped.units is result.units
    assert [a["disposition"] for a in scoped.assessments] == ["review", "out_of_scope"]
    # The run it was given is not changed.
    assert [a["disposition"] for a in result.assessments] == ["review", "review"]
    stored = json.loads((tmp_path / "assessments.json").read_text(encoding="utf-8"))
    assert stored == scoped.assessments
    assert (tmp_path / "assessments.json").read_bytes().endswith(b"\n")


def test_javascript_has_no_scope(tmp_path: Path):
    result = _result("tests/test_run.py")
    assert (
        scope_and_store(result, _profile(SCOPED), language="javascript", folder=tmp_path) is result
    )
