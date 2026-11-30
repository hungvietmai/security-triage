"""Unregistered CWE-78 JavaScript profiles selecting evidence-list-v2.

Only external tools are scripted. The real scan task locates, reconciles, ranks,
adjudicates, scopes, lists and persists synthetic calls. A test-local Semgrep DCP
alert replaces ESLint's plain-call alert so that call has an audit-only P2 claim.
The promisified call retains the flow test's CodeQL-backed alert.
"""

import hashlib
import json
import uuid
from typing import Any

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.features.scans.models import Scan
from app.features.triage.models import LocationUnit, UnitAssessment
from app.scanners.pipeline import PipelineResult, PipelineStatus
from app.scanners.profile import load_composite_profile, load_profile
from app.workflows.scans import task as scan_module
from app.workflows.scans.results import LanguageResult
from app.workflows.scans.scope_step import apply_member_review_list
from tests.workflows.scans import test_cwe78_javascript_flow as flow
from tests.workflows.scans import test_cwe78_javascript_member as base
from tests.workflows.scans import test_cwe78_review_scope as python_scope
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_api import project_id, queued  # noqa: F401
from tests.workflows.scans.test_composite_scan import _scan as create_scan
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

MEMBER, OLD_MEMBER = "command-injection-js-v0.2", "command-injection-js-v0.1"
COMPOSITE, OLD_COMPOSITE = "multi-cwe-v0.32", "multi-cwe-v0.28"
MANIFESTS = {
    name: f"profiles/{name}/profile.json" for name in (MEMBER, OLD_MEMBER, COMPOSITE, OLD_COMPOSITE)
}
LIST = "evidence-list-v2"
PREDECESSOR_HASHES = {
    OLD_MEMBER: "04d89a9b3009087a144489a83cdb63963d8788bdf8833aca19029c31fa25fd4f",
    OLD_COMPOSITE: "4e5141c3ada1bf8d54a7cecc47f12ea75b69388f30d3fa930a17cce469e8e5c9",
}


@pytest.fixture
def corroboration_profiles(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> Settings:
    """Extend only the scan task's settings, after the standard-pack fixture is ready."""
    request.getfixturevalue("standard_pack")
    settings = get_settings()
    extended = settings.model_copy(
        update={"scan_profiles": {**settings.scan_profiles, **MANIFESTS}}
    )
    monkeypatch.setattr(scan_module, "get_settings", lambda: extended)
    return extended


def _manifest(name: str) -> dict[str, Any]:
    return dict(json.loads((get_settings().triage_root / MANIFESTS[name]).read_bytes()))


@pytest.mark.parametrize("name", PREDECESSOR_HASHES)
def test_predecessor_manifests_remain_byte_identical(name: str) -> None:
    data = (get_settings().triage_root / MANIFESTS[name]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == PREDECESSOR_HASHES[name]


def test_member_loads_with_only_the_new_identity_and_review_list() -> None:
    settings = get_settings()
    new = load_profile(settings.triage_root, MANIFESTS[MEMBER])
    old = load_profile(settings.triage_root, MANIFESTS[OLD_MEMBER])
    assert MEMBER not in settings.scan_profiles
    assert list(new.configs) == ["javascript"]
    assert new.profile_id == MEMBER
    assert new.policy == old.policy and new.policy_sha256 == old.policy_sha256
    assert new.rule_claims == old.rule_claims
    assert new.rule_claims_sha256 == old.rule_claims_sha256
    assert new.sink_locators == old.sink_locators
    assert new.semgrep_rule_ids == old.semgrep_rule_ids

    before = (settings.triage_root / f"profiles/{OLD_MEMBER}/javascript.json").read_bytes()
    after = (settings.triage_root / f"profiles/{MEMBER}/javascript.json").read_bytes()
    assert after == before.replace(
        b'"config_id": "command-injection-js-v0.1-javascript"',
        b'"config_id": "command-injection-js-v0.2-javascript"',
    ).replace(b'"review_list": "evidence-list-v1"', b'"review_list": "evidence-list-v2"')
    assert new.configs["javascript"]["review_list"] == LIST

    expected = _manifest(OLD_MEMBER)
    expected["profile_id"] = MEMBER
    expected["languages"]["javascript"]["config"] = f"profiles/{MEMBER}/javascript.json"
    expected["specification"] = f"profiles/{MEMBER}/PROFILE.md"
    actual = _manifest(MEMBER)
    for name in ("javascript.json", "PROFILE.md"):
        del expected["files"][f"profiles/{OLD_MEMBER}/{name}"]
        path = f"profiles/{MEMBER}/{name}"
        data = (settings.triage_root / path).read_bytes()
        expected["files"][path] = hashlib.sha256(data).hexdigest()
    assert actual == expected


def test_composite_loads_with_only_the_new_javascript_member() -> None:
    settings = get_settings()
    new = load_composite_profile(settings.triage_root, MANIFESTS[COMPOSITE])
    old = load_composite_profile(settings.triage_root, MANIFESTS[OLD_COMPOSITE])
    # Registered for the API only after the H5-JS measurement; the member never is.
    assert settings.scan_profiles[COMPOSITE] == MANIFESTS[COMPOSITE]
    assert MEMBER not in settings.scan_profiles
    assert new.profile_id == COMPOSITE
    assert new.composition == old.composition == "family-composition-v0.3"
    assert new.review_order == old.review_order
    assert new.members[1][1].profile_id == MEMBER
    assert list(new.members[0][1].configs) == ["python"]
    assert list(new.members[1][1].configs) == ["javascript"]
    for index, ((family, member), (before_family, before)) in enumerate(
        zip(new.members, old.members, strict=True)
    ):
        assert family == before_family
        if index != 1:
            assert member == before
    assert scan_module.worst_case_seconds(new) == scan_module.worst_case_seconds(old)

    expected = _manifest(OLD_COMPOSITE)
    expected["profile_id"] = COMPOSITE
    expected["members"][1]["profile_id"] = MEMBER
    expected["members"][1]["profile"] = MANIFESTS[MEMBER]
    expected["specification"] = f"profiles/{COMPOSITE}/COMPOSITION.md"
    for before_path, after in (
        (MANIFESTS[OLD_MEMBER], MANIFESTS[MEMBER]),
        (f"profiles/{OLD_COMPOSITE}/COMPOSITION.md", expected["specification"]),
    ):
        del expected["files"][before_path]
        expected["files"][after] = hashlib.sha256(
            (settings.triage_root / after).read_bytes()
        ).hexdigest()
    assert _manifest(COMPOSITE) == expected


@pytest.mark.parametrize(
    "relative",
    [
        f"profiles/{MEMBER}/profile.json",
        f"profiles/{MEMBER}/javascript.json",
        f"profiles/{MEMBER}/PROFILE.md",
        f"profiles/{COMPOSITE}/profile.json",
        f"profiles/{COMPOSITE}/COMPOSITION.md",
    ],
)
def test_new_profile_files_use_lf_without_a_bom(relative: str) -> None:
    data = (get_settings().triage_root / relative).read_bytes()
    assert b"\r" not in data
    assert not data.startswith(b"\xef\xbb\xbf")
    assert data.endswith(b"\n")
    data.decode("utf-8")


@pytest.mark.parametrize("status", ["partial", "failed", "completed"])
def test_member_review_list_uses_pipeline_completeness(status: PipelineStatus) -> None:
    settings = get_settings()
    profile = load_profile(settings.triage_root, MANIFESTS[MEMBER])
    assessment = {
        "unit_id": "dcp-only",
        "priority": "P2",
        "disposition": "review",
        "tools": ["semgrep"],
        "finding_evidence": [
            {
                "tool": "semgrep",
                "canonical_rule_id": "detect-child-process",
                "claim_family": "flow",
                "audit_oriented": True,
            }
        ],
    }
    result = LanguageResult(
        language="javascript",
        pipeline=PipelineResult(
            status=status,
            steps={},
            findings=[],
            codeql_query_files=None,
            codeql_pack_manifest=None,
        ),
        tool_versions={},
        units=[],
        assessments=[assessment],
    )
    after = apply_member_review_list(result, profile, language="javascript")
    assert after is not result and after.pipeline is result.pipeline
    assert after.units is result.units
    assert result.assessments == [assessment] and "review_list" not in assessment
    entry = after.assessments[0]["review_list"]
    assert entry["corroboration"] == {"tools": ["semgrep"], "non_audit_flow_rules": []}
    if status == "completed":
        assert entry["list"] == "reference"
        assert "run_complete" not in entry
    else:
        assert entry["list"] == "review"
        assert entry["run_complete"] is False
        assert entry["reason"] == (
            "Danh sách rà: bậc P2; lượt quét không hoàn tất (có công cụ không chạy xong), "
            "nên chưa xét được việc có công cụ thứ hai hay truy vấn có luồng dữ liệu xác nhận; "
            "mục được giữ trên danh sách rà như evidence-list-v1."
        )


def _with_dcp_and_codeql(**kwargs: Any) -> PipelineResult:
    result = flow._with_mcp_alert(**kwargs)
    # This module alone replaces the plain call's ESLint alert with Semgrep DCP.
    result.findings[:] = [finding for finding in result.findings if finding["tool"] != "eslint"]
    for number, path in enumerate((base.CODE, base.TEST)):
        result.findings.append(
            base._finding(
                f"semgrep:0:{number}",
                "tmp.detect-child-process",
                path,
                "'ls ' + dir",
                kwargs["snapshot_sha256"],
            )
        )
    return result


def _stored_assessments(engine: Engine, scan_id: str) -> dict[tuple[Any, Any], dict[str, Any]]:
    """Read every stored assessment field except database row identity and creation time."""
    with Session(engine) as session:
        rows = session.execute(
            select(LocationUnit, UnitAssessment)
            .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
            .where(LocationUnit.scan_id == uuid.UUID(scan_id))
        ).all()
        result = {}
        for unit, assessment in rows:
            if unit.analysis_family not in (None, python_scope.FAMILY):
                continue
            place = (unit.path, unit.start_line)
            assert place not in result
            result[place] = {
                "unit_key": unit.unit_key,
                **{
                    column.name: getattr(assessment, column.name)
                    for column in UnitAssessment.__table__.columns
                    if column.name not in {"id", "unit_id", "created_at", "updated_at"}
                },
            }
        return result


def _javascript_scan(engine: Engine, profile: str) -> dict[tuple[Any, Any], dict[str, Any]]:
    storage = FakeStorage()
    scan_id = create_scan(
        engine, storage, {base.CODE: base.SOURCE, base.TEST: base.SOURCE}, profile
    )
    status = scan_module.execute_scan(
        uuid.UUID(scan_id),
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=_with_dcp_and_codeql,
        invoke_fn=base._locator,
        analyze_fn=base._empty_pass,
        pass_fn=base._member_pass,
    )
    assert status == "completed"
    with Session(engine) as session:
        artifacts = session.get_one(Scan, uuid.UUID(scan_id)).artifacts

    def stored(name: str) -> Any:
        key = artifacts[f"javascript/{name}"]["key"]
        return json.loads(storage.objects[(get_settings().s3_bucket, key)])

    units = {unit["unit_id"]: unit for unit in stored("units.json")}
    assert sorted(finding["raw_id"] for finding in stored("findings.json")) == sorted(
        raw_id for unit in units.values() for raw_id in unit["raw_finding_ids"]
    )
    persisted = _stored_assessments(engine, scan_id)
    result = {}
    for assessment in stored("assessments.json"):
        unit = units[assessment["unit_id"]]
        place = (unit["path"], unit["sink_span"]["startLine"])
        assert place not in result
        result[place] = {**assessment, "unit": unit}
        row = persisted[place]
        assert row["evidence"] == assessment
        assert row["review_list"] == (assessment.get("review_list") or {}).get("list")
    assert result.keys() == persisted.keys()
    return result


@pytest.mark.usefixtures("corroboration_profiles")
@pytest.mark.parametrize(("new", "old"), [(MEMBER, OLD_MEMBER), (COMPOSITE, OLD_COMPOSITE)])
def test_scan_moves_only_the_dcp_only_p2_call_to_reference(
    engine: Engine, new: str, old: str
) -> None:
    after, before = _javascript_scan(engine, new), _javascript_scan(engine, old)
    assert (
        set(after)
        == set(before)
        == {
            (path, line)
            for path in (base.CODE, base.TEST)
            for line in (base.PROMISIFIED_LINE, base.PLAIN_LINE)
        }
    )
    excluded = {"review_list", "spec_sha256"}
    for place, assessment in after.items():
        previous = before[place]
        assert {key: value for key, value in assessment.items() if key not in excluded} == {
            key: value for key, value in previous.items() if key not in excluded
        }
        if place[0] == base.TEST:
            assert assessment["disposition"] == base.OUTSIDE
            assert "review_list" not in assessment
        else:
            assert assessment["disposition"] == "review"
            assert assessment["review_list"]["version"] == LIST
            assert previous["review_list"]["version"] == "evidence-list-v1"

    dcp = after[(base.CODE, base.PLAIN_LINE)]
    assert dcp["priority"] == "P2" and dcp["tools"] == ["semgrep"]
    (claim,) = dcp["finding_evidence"]
    assert claim["canonical_rule_id"] == "detect-child-process"
    assert claim["definition_verified"] is True
    assert claim["claim_family"] == "flow" and claim["audit_oriented"] is True
    assert dcp["review_list"]["list"] == "reference"
    assert dcp["review_list"]["corroboration"] == {
        "tools": ["semgrep"],
        "non_audit_flow_rules": [],
    }
    assert before[(base.CODE, base.PLAIN_LINE)]["review_list"]["list"] == "review"
    codeql = after[(base.CODE, base.PROMISIFIED_LINE)]
    assert codeql["priority"] == "P1" and codeql["tools"] == ["codeql", "semgrep"]
    assert codeql["review_list"]["list"] == "review"
    assert flow.MCP_RULE in codeql["review_list"]["corroboration"]["non_audit_flow_rules"]


@pytest.mark.usefixtures("corroboration_profiles")
def test_python_cwe_78_stored_assessments_equal_v0_28(engine: Engine) -> None:
    before_id = python_scope._scan(engine, OLD_COMPOSITE)
    after_id = python_scope._scan(engine, COMPOSITE)
    before = _stored_assessments(engine, before_id)
    after = _stored_assessments(engine, after_id)
    assert after == before and after
    assert {row["disposition"] for row in after.values()} >= {"review", base.OUTSIDE, "filtered"}
    assert all(row["review_list"] is None for row in after.values())


def test_multi_cwe_v032_is_registered_for_the_api(client, project_id, queued) -> None:  # noqa: F811
    """The experimental composite is in the settings and the API accepts it (not the form)."""
    settings = get_settings()
    assert settings.scan_profiles[COMPOSITE] == MANIFESTS[COMPOSITE]
    load_composite_profile(settings.triage_root, MANIFESTS[COMPOSITE])
    body = {"source": {"kind": "npm", "package": "demo", "version": "1.0.0"}, "profile": COMPOSITE}
    response = client.post(f"/api/v1/projects/{project_id}/scans", json=body)
    assert response.status_code == 202
    assert client.get(f"/api/v1/scans/{response.json()['scan_id']}").json()["profile"] == COMPOSITE
    assert queued == [response.json()["scan_id"]]
