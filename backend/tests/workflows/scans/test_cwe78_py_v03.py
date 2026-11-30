"""Opt-in Python v0.3 profiles through real scan tasks with synthetic tool outputs.

Location, reconciliation, claims, adjudication, composition and persistence stay real.
Only scanner results are scripted; frozen research sources are never read or executed.
"""

import copy
import dataclasses
import hashlib
import json
import uuid
from typing import Any

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.scans.models import Scan
from app.features.triage.models import LocationUnit, UnitAssessment
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import load_composite_profile, load_profile
from app.triage.sinks_python_v3 import locate_python_sinks_v3
from app.workflows.scans import task as scan_module
from app.workflows.scans.families import members_of
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_composite_scan import _never_invoked, _scan
from tests.workflows.scans.test_cwe78_py_both import _manifest
from tests.workflows.scans.test_cwe78_py_v02 import SOURCE
from tests.workflows.scans.test_cwe78_py_v02 import _pipeline as _v02_pipeline
from tests.workflows.scans.test_cwe78_review_scope import _empty_member_pass, _empty_pass
from tests.workflows.scans.test_per_reason_scan import _finding
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

MEMBER, COMPOSITE = "command-injection-py-v0.3", "multi-cwe-v0.35"
OLD_MEMBER, OLD_COMPOSITE = "command-injection-py-v0.2", "multi-cwe-v0.34"
PREDECESSOR_HASHES = {
    OLD_MEMBER: "2e9759911bed4beba71bb7343cf2337ca72fa4070116732d853004534d3765b8",
    OLD_COMPOSITE: "06f3a85135df32211d4b2676d34e11e8b4802808f517f88217f7418e41387e45",
}
FILES = {"app.py": SOURCE, "other.py": SOURCE, "tests/test_app.py": SOURCE}
DEEP_SOURCE = (
    "import os\nimport pexpect\nvalue = "
    + " + ".join(["x"] * 599 + ["pexpect.spawn(cmd)"])
    + "\nos.system(cmd)\n"
)
EXPECTED_LISTS = {
    7: "reference",
    8: "review",
    9: "review",
    10: "review",
    11: "reference",
    12: "reference",
    13: "reference",
    14: "reference",
}
FILE_INCOMPLETE = (
    "Danh sách rà: tệp này chưa được mọi công cụ phân tích xong (có công cụ không chạy xong "
    "trên tệp), nên chưa xét được việc có công cụ thứ hai hay truy vấn có luồng dữ liệu xác "
    "nhận; mục được giữ trên danh sách rà."
)


def _replace_pins(manifest: dict[str, Any], replacements: dict[str, str]) -> None:
    root = get_settings().triage_root
    for before, after in replacements.items():
        del manifest["files"][before]
        manifest["files"][after] = hashlib.sha256((root / after).read_bytes()).hexdigest()


def test_member_and_composite_load_with_only_intended_changes() -> None:
    root = get_settings().triage_root
    member = load_profile(root, f"profiles/{MEMBER}/profile.json")
    before = load_profile(root, f"profiles/{OLD_MEMBER}/profile.json")
    assert member.profile_id == MEMBER and list(member.configs) == ["python"]
    assert member.policy == before.policy and member.policy_sha256 == before.policy_sha256
    assert member.rule_claims == before.rule_claims
    assert member.rule_claims_sha256 == before.rule_claims_sha256
    assert member.semgrep_rule_ids == before.semgrep_rule_ids
    new, old = member.configs["python"], before.configs["python"]
    assert {key for key in new.keys() | old.keys() if new.get(key) != old.get(key)} == {
        "config_id",
        "purpose",
        "python_locator",
        "review_list",
    }
    assert new["config_id"] == f"{MEMBER}-python"
    assert new["python_locator"] == "python-sinks-v3"
    assert new["review_list"] == "evidence-list-py-v2"
    expected = _manifest(OLD_MEMBER)
    expected["profile_id"] = MEMBER
    expected["specification"] = f"profiles/{MEMBER}/PROFILE.md"
    expected["languages"]["python"]["config"] = f"profiles/{MEMBER}/python.json"
    _replace_pins(
        expected,
        {
            f"profiles/{OLD_MEMBER}/{name}": f"profiles/{MEMBER}/{name}"
            for name in ("PROFILE.md", "python.json")
        },
    )
    assert _manifest(MEMBER) == expected

    composite = load_composite_profile(root, f"profiles/{COMPOSITE}/profile.json")
    previous = load_composite_profile(root, f"profiles/{OLD_COMPOSITE}/profile.json")
    assert composite.composition == previous.composition == "family-composition-v0.3"
    assert composite.review_order == previous.review_order
    assert composite.members[0][1] == member
    assert composite.members[1:] == previous.members[1:]
    assert members_of(composite)[0].profile.profile_id == MEMBER
    expected = _manifest(OLD_COMPOSITE)
    expected["profile_id"] = COMPOSITE
    expected["specification"] = f"profiles/{COMPOSITE}/COMPOSITION.md"
    expected["members"][0].update(profile_id=MEMBER, profile=f"profiles/{MEMBER}/profile.json")
    assert expected["members"][0]["languages"] == ["python"]
    _replace_pins(
        expected,
        {
            f"profiles/{OLD_MEMBER}/profile.json": f"profiles/{MEMBER}/profile.json",
            f"profiles/{OLD_COMPOSITE}/COMPOSITION.md": expected["specification"],
        },
    )
    assert _manifest(COMPOSITE) == expected


@pytest.mark.parametrize("name", PREDECESSOR_HASHES)
def test_predecessor_manifests_are_byte_identical(name: str) -> None:
    path = get_settings().triage_root / f"profiles/{name}/profile.json"
    assert hashlib.sha256(path.read_bytes()).hexdigest() == PREDECESSOR_HASHES[name]


def _pipeline(
    files: dict[str, str], partial: str | None, *, deep: bool, **kwargs: Any
) -> PipelineResult:
    result = _v02_pipeline(**kwargs)
    for name in ("semgrep-version", "bandit-version", "codeql-version", "codeql-create"):
        result.steps[name] = {"status": "completed", "exit_code": 0, "argv": ["scripted-tool"]}
    findings = []
    for path in files:
        if deep:
            for index, sink in enumerate(locate_python_sinks_v3(path, files[path])):
                tool, rule = (
                    ("semgrep", "tmp.st-py-pexpect")
                    if sink["sink_kind"] == "pexpect.spawn"
                    else ("codeql", "py/command-line-injection")
                )
                finding = _finding(
                    f"{tool}:0:{index}", rule, sink["span"], kwargs["snapshot_sha256"]
                )
                finding["reported_path"] = path
                findings.append(finding)
        else:
            for original in result.findings:
                finding = copy.deepcopy(original)
                finding["raw_id"] += f":{path}"
                finding["reported_path"] = path
                findings.append(finding)
    if partial is not None:
        result.steps[partial]["status"] = "partial"
        if partial == "bandit":
            document = {
                "runs": [
                    {
                        "invocations": [
                            {
                                "toolExecutionNotifications": [
                                    {
                                        "level": "error",
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "app.py"}
                                                }
                                            }
                                        ],
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }
            (kwargs["output"] / "bandit.sarif").write_text(json.dumps(document), encoding="utf-8")
        else:
            # A real partial CodeQL analysis does not run its evidence pass.
            del result.steps["codeql-evidence"]
    return dataclasses.replace(
        result, status="partial" if partial else "completed", findings=findings
    )


def _run(
    engine: Engine,
    profile: str,
    *,
    partial: str | None = None,
    deep: bool = False,
) -> tuple[dict[tuple[str, int], dict[str, Any]], dict[str, Any]]:
    files = {"app.py": DEEP_SOURCE} if deep else FILES
    storage = FakeStorage()
    scan_id = uuid.UUID(_scan(engine, storage, files, profile))
    captured: list[PipelineResult] = []

    def run_pipeline(**kwargs: Any) -> PipelineResult:
        result = _pipeline(files, partial, deep=deep, **kwargs)
        captured.append(result)
        return result

    status = scan_module.execute_scan(
        scan_id,
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=run_pipeline,
        invoke_fn=_never_invoked,
        analyze_fn=_empty_pass,
        pass_fn=_empty_member_pass,
    )
    expected_status = "partial" if partial or (deep and profile == OLD_MEMBER) else "completed"
    assert status == expected_status
    settings = get_settings()
    with Session(engine) as session:
        scan = session.get_one(Scan, scan_id)
        assert scan.status == expected_status
        artifacts = scan.artifacts
        rows = session.execute(
            select(LocationUnit, UnitAssessment)
            .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
            .where(LocationUnit.scan_id == scan_id)
        ).all()
        stored = {unit.unit_key: (unit, row) for unit, row in rows}

    data = {
        kind: json.loads(
            storage.objects[(settings.s3_bucket, artifacts[f"python/{kind}.json"]["key"])]
        )
        for kind in ("units", "assessments", "findings")
    }
    units = {unit["unit_id"]: unit for unit in data["units"]}
    assert stored.keys() == units.keys()
    assert sorted(f["raw_id"] for f in data["findings"]) == sorted(
        raw_id for unit in units.values() for raw_id in unit["raw_finding_ids"]
    )
    assessments = {}
    for assessment in data["assessments"]:
        unit = units[assessment["unit_id"]]
        persisted, row = stored[assessment["unit_id"]]
        assert row.evidence == assessment
        assert row.disposition == assessment["disposition"]
        assert row.review_list == assessment.get("review_list", {}).get("list")
        assert persisted.path == unit["path"]
        assert all(claim["definition_verified"] for claim in assessment["finding_evidence"])
        region = unit["sink_span"] or unit["reported_region"]
        key = (unit["path"], region["startLine"])
        assert key not in assessments
        assessments[key] = {"assessment": assessment, "unit": unit}
    assert len(assessments) == (2 if deep else len(EXPECTED_LISTS) * len(files))
    return assessments, dict(captured[0].steps["sink-locator"])


@pytest.fixture
def opt_in_profiles(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = get_settings()
    extended = settings.model_copy(
        update={
            "scan_profiles": {
                **settings.scan_profiles,
                **{
                    name: f"profiles/{name}/profile.json"
                    for name in (OLD_MEMBER, MEMBER, COMPOSITE)
                },
            }
        }
    )
    monkeypatch.setattr(scan_module, "get_settings", lambda: extended)


@pytest.mark.parametrize("profile", [MEMBER, COMPOSITE])
@pytest.mark.parametrize("partial", [None, "bandit", "codeql"])
def test_scan_lists_and_every_disposition_equal_v02(
    engine: Engine,
    standard_pack: None,  # noqa: F811
    opt_in_profiles: None,
    profile: str,
    partial: str | None,
) -> None:
    before, _ = _run(engine, OLD_MEMBER, partial=partial)
    after, locator = _run(engine, profile, partial=partial)
    complete = _run(engine, OLD_MEMBER)[0] if partial == "bandit" else before
    assert locator["status"] == "completed" and locator["unparsed_files"] == []
    assert after.keys() == before.keys()
    for (path, line), entry in after.items():
        assessment = entry["assessment"]
        old = before[(path, line)]["assessment"]
        expected_disposition = "out_of_scope" if path.startswith("tests/") else "review"
        assert assessment["disposition"] == old["disposition"] == expected_disposition
        if expected_disposition == "out_of_scope":
            assert "review_list" not in assessment and "review_list" not in old
            continue
        listing = assessment["review_list"]
        if partial == "bandit" and path == "app.py":
            expected = {
                **complete[(path, line)]["assessment"]["review_list"],
                "list": "review",
                "reason": FILE_INCOMPLETE,
                "file_complete": False,
            }
            assert listing == expected
        elif partial == "codeql":
            assert listing == old["review_list"]
            assert listing["list"] == "review" and listing["run_complete"] is False
        else:
            assert listing["list"] == EXPECTED_LISTS[line]
            assert "file_complete" not in listing and "run_complete" not in listing
            assert listing == complete[(path, line)]["assessment"]["review_list"]


@pytest.mark.parametrize("profile", [MEMBER, COMPOSITE])
def test_deep_expression_is_located_without_changing_any_disposition(
    engine: Engine,
    standard_pack: None,  # noqa: F811
    opt_in_profiles: None,
    profile: str,
) -> None:
    before, old_locator = _run(engine, OLD_MEMBER, deep=True)
    after, locator = _run(engine, profile, deep=True)
    assert old_locator["status"] == "partial"
    assert locator == {"status": "completed", "raw_findings": 2, "unparsed_files": []}
    assert after.keys() == before.keys() == {("app.py", 3), ("app.py", 4)}
    for key in before:
        assert after[key]["assessment"]["disposition"] == before[key]["assessment"]["disposition"]
        assert after[key]["assessment"]["disposition"] == "review"
    call = after[("app.py", 3)]["unit"]
    assert call["sink_kind"] == "pexpect.spawn"
    assert call["sink_span"] == locate_python_sinks_v3("app.py", DEEP_SOURCE)[0]["span"]
    assert before[("app.py", 3)]["unit"]["sink_span"] is None


def test_unregistered_and_worst_case_within_limits() -> None:
    settings = get_settings()
    assert MEMBER not in settings.scan_profiles and COMPOSITE not in settings.scan_profiles
    for new, old, loader in (
        (MEMBER, OLD_MEMBER, load_profile),
        (COMPOSITE, OLD_COMPOSITE, load_composite_profile),
    ):
        current = loader(settings.triage_root, f"profiles/{new}/profile.json")
        previous = loader(settings.triage_root, f"profiles/{old}/profile.json")
        assert scan_module.worst_case_seconds(current) == scan_module.worst_case_seconds(previous)
        assert scan_module.worst_case_seconds(current) <= scan_module.SOFT_TIME_LIMIT
