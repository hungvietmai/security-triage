"""B2 audit claims change persisted lists through real scan tasks on synthetic source.

Only external scanner results are scripted; location, claims, adjudication, composition
and persistence run normally. Both member versions receive identical findings.
"""

import copy
import hashlib
import json
import shutil
import uuid
from typing import Any

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.scans.models import Scan
from app.features.triage.models import LocationUnit, UnitAssessment
from app.scanners import bandit
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import load_composite_profile, load_profile
from app.scanners.provenance import pinned_file
from app.scanners.semgrep import stage_rule
from app.triage.sinks_python_v2 import locate_python_sinks_v2
from app.workflows.scans import task as scan_module
from app.workflows.scans.families import members_of
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_composite_scan import _never_invoked, _scan
from tests.workflows.scans.test_cwe78_py_both import PACK, WRAPPER_RULE, _manifest
from tests.workflows.scans.test_cwe78_review_scope import _empty_member_pass, _empty_pass
from tests.workflows.scans.test_per_reason_scan import _finding
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

MEMBER, COMPOSITE = "command-injection-py-v0.2", "multi-cwe-v0.34"
OLD_MEMBER, OLD_COMPOSITE = "command-injection-py-v0.1", "multi-cwe-v0.33"
PREDECESSOR_HASHES = {
    OLD_MEMBER: "7483a5bcf55e3a71b5e4e1a8f4bb95210cded79dceb9405f7ec6016010f41487",
    OLD_COMPOSITE: "60fcd43b560dab89406acb319696ea2a6b41aab656d94067ad48aa2932ac8cf0",
}
SOURCE = """import os
import anyio
import pexpect
from pexpect.popen_spawn import PopenSpawn

def example(command):
    wrapper(command)
    os.system(command)
    os.system(command)
    os.system(command)
    anyio.run_process(command)
    os.system(command)
    pexpect.spawn(command)
    PopenSpawn(command)

def wrapper(command):
    os.system(command)
"""
SINKS = {sink["span"]["startLine"]: sink for sink in locate_python_sinks_v2("app.py", SOURCE)}


def test_member_and_composite_load_with_only_intended_changes() -> None:
    root = get_settings().triage_root
    member = load_profile(root, f"profiles/{MEMBER}/profile.json")
    before = load_profile(root, f"profiles/{OLD_MEMBER}/profile.json")
    assert member.profile_id == MEMBER and list(member.configs) == ["python"]
    assert member.policy == before.policy and member.policy_sha256 == before.policy_sha256
    assert member.semgrep_rule_ids == before.semgrep_rule_ids
    new, old = member.configs["python"], before.configs["python"]
    assert {k for k in new.keys() | old.keys() if new.get(k) != old.get(k)} == {
        "config_id",
        "purpose",
    }
    assert new["config_id"] == f"{MEMBER}-python"
    expected_claims = copy.deepcopy(before.rule_claims)
    expected_claims.update(
        version="rule-claims-py-v2",
        status="experimental_profile_command_injection_py_v0.2",
        supersedes="rule-claims-py-v1 (B2 wrapper-call-site reclassified as audit)",
    )
    for rule in expected_claims["rules"]:
        if rule["rule_id"] == WRAPPER_RULE:
            rule.update(claim_family="audit", audit_oriented=True)
    assert member.rule_claims == expected_claims

    expected = _manifest(OLD_MEMBER)
    expected["profile_id"] = MEMBER
    for key, old_path, new_path in (
        ("specification", f"profiles/{OLD_MEMBER}/PROFILE.md", f"profiles/{MEMBER}/PROFILE.md"),
        (
            "rule_claims",
            f"profiles/{OLD_MEMBER}/rule-claims-py-v1.json",
            f"profiles/{MEMBER}/rule-claims-py-v2.json",
        ),
        ("config", f"profiles/{OLD_MEMBER}/python.json", f"profiles/{MEMBER}/python.json"),
    ):
        if key == "config":
            expected["languages"]["python"][key] = new_path
        else:
            expected[key] = new_path
        del expected["files"][old_path]
        expected["files"][new_path] = hashlib.sha256((root / new_path).read_bytes()).hexdigest()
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
    for old_path, new_path in (
        (f"profiles/{OLD_MEMBER}/profile.json", f"profiles/{MEMBER}/profile.json"),
        (f"profiles/{OLD_COMPOSITE}/COMPOSITION.md", expected["specification"]),
    ):
        del expected["files"][old_path]
        expected["files"][new_path] = hashlib.sha256((root / new_path).read_bytes()).hexdigest()
    assert _manifest(COMPOSITE) == expected


@pytest.mark.parametrize("name", PREDECESSOR_HASHES)
def test_predecessor_manifests_are_byte_identical(name: str) -> None:
    path = get_settings().triage_root / f"profiles/{name}/profile.json"
    assert hashlib.sha256(path.read_bytes()).hexdigest() == PREDECESSOR_HASHES[name]


def _pipeline(**kwargs: Any) -> PipelineResult:
    root, output = kwargs["repository_root"], kwargs["output"]
    for index, rule in enumerate(kwargs["semgrep_rules"]):
        stage_rule(rule, output / f"rule-{index}.yaml", repository_root=root)
    shutil.copyfile(pinned_file(kwargs["bandit"]["config"], root), output / bandit.STAGED_CONFIG)
    assert kwargs["python_query_pack"] == kwargs["repository_root"] / PACK
    snapshot = kwargs["snapshot_sha256"]
    findings = []
    cases = [
        (7, "codeql", WRAPPER_RULE),
        (8, "codeql", WRAPPER_RULE),
        (8, "bandit", "B605"),
        (9, "codeql", WRAPPER_RULE),
        (9, "semgrep", "tmp.dangerous-system-call"),
        (10, "codeql", "py/command-line-injection"),
        (11, "semgrep", "tmp.st-py-anyio-process"),
        (12, "bandit", "B605"),
        (13, "semgrep", "tmp.st-py-pexpect"),
        (14, "semgrep", "tmp.st-py-pexpect"),
    ]
    for index, (line, tool, rule) in enumerate(cases):
        span = (
            SINKS[line]["span"]
            if line in SINKS
            else {
                "startLine": line,
                "startColumn": 5,
                "endLine": line,
                "endColumn": 21,
            }
        )
        findings.append(_finding(f"{tool}:0:{index}", rule, span, snapshot))
    return PipelineResult(
        status="completed",
        steps={
            name: {"status": "completed", "exit_code": 0, "argv": ["scripted-tool"]}
            for name in ("semgrep", "bandit", "codeql", "semgrep-evidence", "codeql-evidence")
        },
        findings=findings,
        codeql_query_files=kwargs["codeql_query_sha256"],
        codeql_pack_manifest=(kwargs["repository_root"] / PACK / "qlpack.yml").read_text(
            encoding="utf-8"
        ),
    )


@pytest.mark.parametrize("profile", [MEMBER, COMPOSITE])
def test_scan_persists_v02_lists_and_preserves_every_v01_disposition(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    standard_pack: None,  # noqa: F811
    profile: str,
) -> None:
    settings = get_settings()
    names = (OLD_MEMBER, MEMBER, COMPOSITE)
    extended = settings.model_copy(
        update={
            "scan_profiles": {
                **settings.scan_profiles,
                **{name: f"profiles/{name}/profile.json" for name in names},
            }
        }
    )
    monkeypatch.setattr(scan_module, "get_settings", lambda: extended)
    dispositions = []
    for name in (OLD_MEMBER, profile):
        storage = FakeStorage()
        scan_id = uuid.UUID(_scan(engine, storage, {"app.py": SOURCE}, name))
        status = scan_module.execute_scan(
            scan_id,
            session_factory=lambda: Session(engine),
            storage=storage,  # type: ignore[arg-type]
            run_pipeline_fn=_pipeline,
            invoke_fn=_never_invoked,
            analyze_fn=_empty_pass,
            pass_fn=_empty_member_pass,
        )
        assert status == "completed"
        with Session(engine) as session:
            artifacts = session.get_one(Scan, scan_id).artifacts
            rows = session.execute(
                select(LocationUnit, UnitAssessment)
                .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
                .where(LocationUnit.scan_id == scan_id)
            ).all()
            stored = {unit.unit_key: (unit, row) for unit, row in rows}

        artifact_data = {
            kind: json.loads(
                storage.objects[(settings.s3_bucket, artifacts[f"python/{kind}.json"]["key"])]
            )
            for kind in ("units", "assessments", "findings")
        }
        units = {unit["unit_id"]: unit for unit in artifact_data["units"]}
        assessments = {
            (units[a["unit_id"]]["sink_span"] or units[a["unit_id"]]["reported_region"])[
                "startLine"
            ]: a
            for a in artifact_data["assessments"]
        }
        assert sorted(f["raw_id"] for f in artifact_data["findings"]) == sorted(
            raw_id for unit in units.values() for raw_id in unit["raw_finding_ids"]
        )
        expected = {
            7: "review" if name == OLD_MEMBER else "reference",
            8: "review",
            9: "review",
            10: "review",
            11: "reference",
            12: "reference",
            13: "reference",
            14: "reference",
        }
        assert assessments.keys() == expected.keys()
        assert stored.keys() == units.keys()
        for line, assessment in assessments.items():
            unit, row = stored[assessment["unit_id"]]
            assert unit.path == "app.py"
            assert row.evidence == assessment
            assert row.disposition == assessment["disposition"] == "review"
            assert row.review_list == assessment["review_list"]["list"] == expected[line]
            assert all(c["definition_verified"] for c in assessment["finding_evidence"])
        for line, callee in ((13, "pexpect.spawn"), (14, "pexpect.popen_spawn.PopenSpawn")):
            unit = units[assessments[line]["unit_id"]]
            assert unit["sink_span"] == SINKS[line]["span"]
            assert unit["sink_kind"] == callee
            # Pinned reconciliation locates B1 calls but has no B1 argument-role rules.
            assert unit["mapping_status"] == "role_unresolved"
        assert units[assessments[7]["unit_id"]]["sink_span"] is None
        assert assessments[8]["tools"] == ["bandit", "codeql"]
        assert assessments[9]["tools"] == ["codeql", "semgrep"]
        dispositions.append({line: a["disposition"] for line, a in assessments.items()})
    assert dispositions[0] == dispositions[1]


def test_unregistered_and_worst_case_within_limits() -> None:
    settings = get_settings()
    assert MEMBER not in settings.scan_profiles and COMPOSITE not in settings.scan_profiles
    new = load_composite_profile(settings.triage_root, f"profiles/{COMPOSITE}/profile.json")
    old = load_composite_profile(settings.triage_root, f"profiles/{OLD_COMPOSITE}/profile.json")
    assert scan_module.worst_case_seconds(new) == scan_module.worst_case_seconds(old)
    assert scan_module.worst_case_seconds(new) <= scan_module.SOFT_TIME_LIMIT
