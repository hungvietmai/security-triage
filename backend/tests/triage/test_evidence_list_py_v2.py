"""Per-file Python review coverage, through the scope workflow and stored assessments."""

import copy
import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest

from app.scanners.pipeline import PipelineResult, PipelineStatus
from app.scanners.process import ProcessRecord
from app.scanners.profile import (
    REVIEW_LISTS,
    ProfileError,
    ScanProfile,
    check_review_list_language,
)
from app.triage.evidence_list import EVIDENCE_LISTS, split_review_list
from app.triage.reconcile import ReconciledUnit
from app.workflows.scans.results import LanguageResult
from app.workflows.scans.scope_step import (
    _py_v2_required_steps,
    apply_member_review_list,
    scope_and_store,
)

VERSION = "evidence-list-py-v2"
PY_V1 = "evidence-list-py-v1"
FILE_INCOMPLETE = (
    "Danh sách rà: tệp này chưa được mọi công cụ phân tích xong (có công cụ không chạy xong "
    "trên tệp), nên chưa xét được việc có công cụ thứ hai hay truy vấn có luồng dữ liệu xác "
    "nhận; mục được giữ trên danh sách rà."
)
STEPS = (
    "semgrep-version",
    "semgrep",
    "semgrep-evidence",
    "bandit-version",
    "bandit",
    "codeql-version",
    "codeql-create",
    "codeql",
    "codeql-evidence",
    "sink-locator",
)


class _LocatorRecord(ProcessRecord):
    unparsed_files: list[object]


def _profile(root: Path, version: str = VERSION) -> ScanProfile:
    return ScanProfile(
        profile_id="synthetic-py-v2",
        manifest_sha256="",
        root=root,
        configs={
            "python": {
                "scanners": ["semgrep", "bandit", "codeql"],
                "python_locator": "python-sinks-v3",
                "review_list": version,
                "adjudication": {"codeql_evidence": {}, "semgrep_evidence": {}},
            }
        },
        semgrep_rule_ids={},
        sink_locators={},
        policy={},
        policy_sha256="",
        specification_sha256="",
        rule_claims={},
        rule_claims_sha256="",
    )


def _result(*, partial: str | None = None) -> LanguageResult:
    units: list[ReconciledUnit] = []
    assessments: list[dict[str, Any]] = []
    for index, path in enumerate(("a.py", "a.py", "b.py", "c.py", "flow.py", "multi.py")):
        tools = ["bandit", "semgrep"] if path == "multi.py" else ["codeql"]
        units.append(
            {
                "unit_id": f"u{index}",
                "snapshot_sha256": "synthetic",
                "path": path,
                "sink_span": None,
                "reported_region": None,
                "argument_role": None,
                "sink_kind": None,
                "callee": None,
                "mapping_status": "unmapped",
                "raw_finding_ids": [],
                "tools": tools,
                "mappings": [],
            }
        )
        assessments.append(
            {
                "unit_id": f"u{index}",
                "disposition": "review",
                "priority": ("P1", "P2", "P3", "U", "P4", "P4")[index],
                "tools": tools,
                "predicate_values": {"flow_claim": True},
                "finding_evidence": [
                    {
                        "canonical_rule_id": "flow" if path == "flow.py" else "B2",
                        "claim_family": "flow" if path == "flow.py" else "audit",
                        "audit_oriented": path != "flow.py",
                    }
                ],
                "adjudication": {"decision": "kept"},
            }
        )
    steps: dict[str, ProcessRecord] = {name: {"status": "completed"} for name in STEPS}
    # Task 1 records this extra field without changing ProcessRecord's public contract.
    steps["sink-locator"] = _LocatorRecord(status="completed", unparsed_files=[])
    if partial is not None:
        steps[partial]["status"] = "partial"
    pipeline = PipelineResult(
        status="partial" if partial else "completed",
        steps=steps,
        findings=[],
        codeql_query_files=None,
        codeql_pack_manifest=None,
    )
    return LanguageResult("python", pipeline, {}, units, assessments)


def _sarif(folder: Path, name: str, *paths: str) -> None:
    notifications = [
        {
            "level": "error",
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}}}],
        }
        for path in paths
    ]
    doc = {"runs": [{"invocations": [{"toolExecutionNotifications": notifications}]}]}
    (folder / f"{name}.sarif").write_text(json.dumps(doc), encoding="utf-8")


def _apply(result: LanguageResult, root: Path) -> list[dict[str, Any]]:
    return apply_member_review_list(
        result, _profile(root), language="python", folder=root
    ).assessments


def _assert_split(result: LanguageResult, root: Path, incomplete: set[str]) -> None:
    expected = split_review_list(result.assessments, version=PY_V1)
    for unit, assessment in zip(result.units, expected, strict=True):
        if unit["path"] in incomplete:
            assessment["review_list"].update(
                {"list": "review", "file_complete": False, "reason": FILE_INCOMPLETE}
            )
    assert _apply(result, root) == expected


def _assert_unknown(result: LanguageResult, root: Path) -> None:
    assert _apply(result, root) == split_review_list(
        result.assessments, version=PY_V1, complete=False
    )


def test_complete_run_equals_py_v1_records_byte_for_byte(tmp_path: Path) -> None:
    result = _result()
    result.assessments[0]["disposition"] = "filtered"
    result.assessments[1]["disposition"] = "out_of_scope"
    original = copy.deepcopy(result)
    expected = split_review_list(result.assessments, version=PY_V1)
    assert (
        json.dumps(_apply(result, tmp_path), ensure_ascii=False).encode()
        == json.dumps(expected, ensure_ascii=False).encode()
    )
    assert result == original


def test_partial_bandit_splits_other_files(tmp_path: Path) -> None:
    result = _result(partial="bandit")
    _sarif(tmp_path, "bandit", "a.py")
    _assert_split(result, tmp_path, {"a.py"})


@pytest.mark.parametrize("name", ["semgrep", "bandit", "sink-locator"])
def test_partial_run_keeps_pathless_unit_file_incomplete(tmp_path: Path, name: str) -> None:
    result = _result(partial=name)
    result.units[3]["path"] = None
    if name == "sink-locator":
        result.pipeline.steps[name] = _LocatorRecord(status="partial", unparsed_files=["a.py"])
    else:
        _sarif(tmp_path, name, "a.py")
    original = copy.deepcopy(result)
    expected = split_review_list(result.assessments, version=PY_V1)
    for index in (0, 1, 3):
        expected[index]["review_list"].update(
            {"list": "review", "file_complete": False, "reason": FILE_INCOMPLETE}
        )
    assert _apply(result, tmp_path) == expected
    assert result == original


def test_complete_run_with_pathless_unit_equals_py_v1(tmp_path: Path) -> None:
    result = _result()
    result.units[3]["path"] = None
    assert _apply(result, tmp_path) == split_review_list(result.assessments, version=PY_V1)


@pytest.mark.parametrize("name", ["semgrep", "bandit", "sink-locator"])
@pytest.mark.parametrize(
    ("unit_path", "incomplete_path"),
    [
        (r"src\a.py", "src/a.py"),
        ("./src/a.py", "src/a.py"),
        ("src/a.py", r"src\a.py"),
        ("src/a.py", "./src/a.py"),
    ],
)
def test_partial_coverage_normalizes_unit_and_incomplete_paths(
    tmp_path: Path, name: str, unit_path: str, incomplete_path: str
) -> None:
    result = _result(partial=name)
    result.units[0]["path"] = unit_path
    if name == "sink-locator":
        result.pipeline.steps[name] = _LocatorRecord(
            status="partial", unparsed_files=[incomplete_path]
        )
    else:
        _sarif(tmp_path, name, incomplete_path)
    _assert_split(result, tmp_path, {unit_path})


def test_partial_semgrep_names_two_files(tmp_path: Path) -> None:
    result = _result(partial="semgrep")
    _sarif(tmp_path, "semgrep", "./a.py", "b.py")
    _assert_split(result, tmp_path, {"a.py", "b.py"})


def test_locator_only_partial(tmp_path: Path) -> None:
    result = _result(partial="sink-locator")
    result.pipeline.steps["sink-locator"] = _LocatorRecord(
        status="partial", unparsed_files=["a.py"]
    )
    # Locator coverage needs no SARIF folder.
    expected = _apply(result, tmp_path)
    assert apply_member_review_list(result, _profile(tmp_path), language="python").assessments == (
        expected
    )
    _assert_split(result, tmp_path, {"a.py"})


def test_partial_sources_union_their_files(tmp_path: Path) -> None:
    result = _result(partial="sink-locator")
    result.pipeline.steps["sink-locator"] = _LocatorRecord(
        status="partial", unparsed_files=["a.py"]
    )
    for name, path in (("semgrep", "b.py"), ("bandit", "flow.py")):
        result.pipeline.steps[name]["status"] = "partial"
        _sarif(tmp_path, name, path)
    _assert_split(result, tmp_path, {"a.py", "b.py", "flow.py"})


def test_partial_codeql_keeps_every_unit_on_review(tmp_path: Path) -> None:
    result = _result(partial="codeql")
    _sarif(tmp_path, "codeql", "a.py")
    del result.pipeline.steps["codeql-evidence"]
    _assert_unknown(result, tmp_path)


@pytest.mark.parametrize("status", ["failed", "partial"])
def test_run_without_usable_per_file_coverage_is_unknown(
    tmp_path: Path, status: PipelineStatus
) -> None:
    result = _result()
    result = dataclasses.replace(
        result, pipeline=dataclasses.replace(result.pipeline, status=status)
    )
    _assert_unknown(result, tmp_path)


def test_absent_by_design_codeql_evidence_is_not_required(tmp_path: Path) -> None:
    result = _result(partial="codeql")
    del result.pipeline.steps["codeql-evidence"]
    required = _py_v2_required_steps(result, _profile(tmp_path).configs["python"])
    assert "codeql-evidence" not in required
    assert required <= result.pipeline.steps.keys()


@pytest.mark.parametrize("name", STEPS)
def test_missing_required_step_keeps_every_unit_on_review(tmp_path: Path, name: str) -> None:
    result = _result()
    del result.pipeline.steps[name]
    _assert_unknown(result, tmp_path)


@pytest.mark.parametrize("name", (*STEPS, "extra-step"))
@pytest.mark.parametrize("status", ["failed", "timeout"])
def test_failed_step_keeps_every_unit_on_review(tmp_path: Path, name: str, status: str) -> None:
    result = _result()
    result.pipeline.steps[name] = {"status": status}
    _assert_unknown(result, tmp_path)


@pytest.mark.parametrize("name", ["semgrep", "bandit"])
@pytest.mark.parametrize("log", ["no_files", "missing", "invalid", "invalid_shape"])
def test_partial_step_without_named_files_is_unknown(tmp_path: Path, name: str, log: str) -> None:
    result = _result(partial=name)
    if log == "no_files":
        _sarif(tmp_path, name)
    elif log == "invalid":
        (tmp_path / f"{name}.sarif").write_text("{", encoding="utf-8")
    elif log == "invalid_shape":
        (tmp_path / f"{name}.sarif").write_text('{"runs": [null]}', encoding="utf-8")
    _assert_unknown(result, tmp_path)


def test_partial_step_without_folder_is_unknown(tmp_path: Path) -> None:
    result = _result(partial="bandit")
    actual = apply_member_review_list(result, _profile(tmp_path), language="python")
    assert actual.assessments == split_review_list(
        result.assessments, version=PY_V1, complete=False
    )


@pytest.mark.parametrize(
    ("status", "unparsed"),
    [
        ("completed", None),
        ("partial", None),
        ("partial", []),
        ("completed", [42]),
        ("partial", [42]),
    ],
)
def test_missing_or_unusable_v3_locator_coverage_is_unknown(
    tmp_path: Path, status: str, unparsed: list[object] | None
) -> None:
    result = _result()
    record: ProcessRecord = {"status": status}
    if unparsed is not None:
        record = _LocatorRecord(status=status, unparsed_files=unparsed)
    result.pipeline.steps["sink-locator"] = record
    _assert_unknown(result, tmp_path)


@pytest.mark.parametrize("name", ["codeql-create", "semgrep-evidence", "codeql-evidence"])
def test_partial_non_file_step_is_unknown(tmp_path: Path, name: str) -> None:
    result = _result(partial=name)
    _sarif(tmp_path, name, "a.py")
    _assert_unknown(result, tmp_path)


def test_unconfigured_evidence_steps_are_not_missing(tmp_path: Path) -> None:
    profile = _profile(tmp_path)
    profile.configs["python"]["adjudication"] = {}
    result = _result(partial="bandit")
    del result.pipeline.steps["codeql-evidence"]
    del result.pipeline.steps["semgrep-evidence"]
    _sarif(tmp_path, "bandit", "a.py")
    expected = _apply(_result(partial="bandit"), tmp_path)
    assert (
        apply_member_review_list(result, profile, language="python", folder=tmp_path).assessments
        == expected
    )


def test_construction_evidence_is_required_when_codeql_completed(tmp_path: Path) -> None:
    profile = _profile(tmp_path)
    profile.configs["python"]["adjudication"] = {"codeql_construction_evidence": {}}
    result = _result()
    del result.pipeline.steps["semgrep-evidence"]
    del result.pipeline.steps["codeql-evidence"]
    assert apply_member_review_list(
        result, profile, language="python", folder=tmp_path
    ).assessments == split_review_list(result.assessments, version=PY_V1, complete=False)


def test_store_passes_folder_and_respects_scope_and_filtered_units(tmp_path: Path) -> None:
    profile = _profile(tmp_path)
    profile.configs["python"]["review_scope"] = "review-scope-v1"
    result = _result(partial="bandit")
    result.units[2]["path"] = "tests/test_b.py"
    result.assessments[0]["disposition"] = "filtered"
    original = copy.deepcopy(result)
    _sarif(tmp_path, "bandit", "a.py")
    scoped = scope_and_store(result, profile, language="python", folder=tmp_path)
    stored = json.loads((tmp_path / "assessments.json").read_text(encoding="utf-8"))
    assert stored == scoped.assessments
    assert "review_list" not in stored[0]
    assert stored[0] == original.assessments[0]
    assert stored[1]["review_list"]["file_complete"] is False
    assert stored[1]["review_list"]["reason"] == FILE_INCOMPLETE
    assert stored[2]["disposition"] == "out_of_scope"
    assert "review_list" not in stored[2]
    assert stored[3]["review_list"]["list"] == "reference"
    assert scoped.units is result.units
    assert result == original
    for before, after in zip(result.assessments, scoped.assessments, strict=True):
        if after["disposition"] != "out_of_scope":
            assert {key: value for key, value in after.items() if key != "review_list"} == before


@pytest.mark.parametrize("version", [None, "evidence-list-v1", "evidence-list-v2", PY_V1])
def test_existing_versions_ignore_new_arguments(version: str | None) -> None:
    assessments = _result().assessments
    assert split_review_list(
        assessments,
        version=version,
        complete=False,
        incomplete_units=frozenset({"u0"}),
        run_unknown=True,
    ) == split_review_list(assessments, version=version, complete=False)


def test_py_v2_without_file_coverage_keeps_incomplete_run_on_review() -> None:
    assessments = _result().assessments
    assert split_review_list(assessments, version=VERSION, complete=False) == split_review_list(
        assessments, version=PY_V1, complete=False
    )


def test_profile_allows_py_v2_only_for_python() -> None:
    assert REVIEW_LISTS == EVIDENCE_LISTS.keys()
    check_review_list_language(VERSION, "python")
    with pytest.raises(ProfileError, match="python"):
        check_review_list_language(VERSION, "javascript")
