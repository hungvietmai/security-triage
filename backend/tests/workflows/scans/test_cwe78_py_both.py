"""Unregistered Python CWE-78 member: B1 patterns, B2 wrappers and persisted lists.

Only scanner outputs are scripted. Snapshot extraction, location, reconciliation,
claims, policy, adjudication, composition and persistence run through the scan task.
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

from app.core.config import Settings, get_settings
from app.features.scans.models import Scan
from app.features.triage.models import LocationUnit, UnitAssessment
from app.scanners import bandit
from app.scanners.pipeline import PipelineResult
from app.scanners.process import ProcessRecord
from app.scanners.profile import load_composite_profile, load_profile
from app.scanners.provenance import pinned_file
from app.scanners.semgrep import stage_rule
from app.triage.sinks_python_v2 import locate_python_sinks_v2
from app.workflows.scans import task as scan_module
from app.workflows.scans.families import members_of
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_composite_scan import _never_invoked, _scan
from tests.workflows.scans.test_cwe78_review_scope import _empty_member_pass, _empty_pass
from tests.workflows.scans.test_per_reason_scan import _finding
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

MEMBER, COMPOSITE = "command-injection-py-v0.1", "multi-cwe-v0.33"
OLD_MEMBER, OLD_COMPOSITE = "command-injection-v0.9", "multi-cwe-v0.32"
PACK = "rules/codeql/command-injection-wrapper-py-v0.1"
PACK_ID = "security-triage/python-command-injection-wrapper@0.1.0"
WRAPPER_QUERY, WRAPPER_RULE = "queries/WrapperCallSite.ql", "st/cwe-78-py/wrapper-call-site"
B1_RULES = ("st-py-asyncio-shell", "st-py-pexpect", "st-py-anyio-process")
MANIFESTS = {name: f"profiles/{name}/profile.json" for name in (MEMBER, COMPOSITE)}
PREDECESSOR_HASHES = {
    OLD_MEMBER: "14ca25066a446af377c000a8800fbd0e3aede718a50b60a28885705d3518d4c2",
    "command-injection-js-v0.2": "c14e221d1bb6798080c426a631ba1aa13350406dc8c2d9573178aa396dc7a193",
    OLD_COMPOSITE: "580dda8878ed2ab112730c50455fdac4c6104e112998aa6b70fb905f9d219ca2",
}
SOURCE = (
    "import os\n"
    "import anyio\n"
    "\n"
    "async def run(command):\n"
    "    os.system(command)\n"
    "    os.system(command)\n"
    "    os.system(command)\n"
    "    wrapper(command)\n"
    "    await anyio.run_process(command)\n"
    "\n"
    "def wrapper(command):\n"
    "    os.system(command)\n"
)
SINKS = {sink["span"]["startLine"]: sink for sink in locate_python_sinks_v2("app.py", SOURCE)}


def _manifest(name: str) -> dict[str, Any]:
    path = get_settings().triage_root / f"profiles/{name}/profile.json"
    return dict(json.loads(path.read_bytes()))


@pytest.fixture
def python_profiles(monkeypatch: pytest.MonkeyPatch, standard_pack: None) -> Settings:  # noqa: F811
    settings = get_settings()
    extended = settings.model_copy(
        update={"scan_profiles": {**settings.scan_profiles, **MANIFESTS}}
    )
    monkeypatch.setattr(scan_module, "get_settings", lambda: extended)
    return extended


def test_member_and_composite_load() -> None:
    root = get_settings().triage_root
    member = load_profile(root, MANIFESTS[MEMBER])
    before = load_profile(root, f"profiles/{OLD_MEMBER}/profile.json")
    assert member.profile_id == MEMBER and list(member.configs) == ["python"]
    assert member.policy == before.policy and member.policy_sha256 == before.policy_sha256
    config, old = member.configs["python"], before.configs["python"]
    changed = {key for key in config.keys() | old.keys() if config.get(key) != old.get(key)}
    assert changed == {
        "config_id",
        "purpose",
        "python_locator",
        "review_list",
        "semgrep_rules",
        "codeql_query_pack",
        "codeql_query_pack_id",
        "codeql_pack_files",
        "codeql_queries",
        "codeql_query_sha256",
        "codeql_query_rules",
    }
    assert config["config_id"] == f"{MEMBER}-python"
    assert config["python_locator"] == "python-sinks-v2"
    assert config["review_list"] == "evidence-list-py-v1"
    assert config["semgrep_rules"][:4] == old["semgrep_rules"]
    assert len(config["semgrep_rules"]) == 7
    for rule, rule_id in zip(config["semgrep_rules"][4:], B1_RULES, strict=True):
        assert rule["path"] == f"rules/semgrep/{MEMBER}/{rule_id}.yaml"
        assert member.semgrep_rule_ids[rule["path"]] == rule_id
        assert hashlib.sha256((root / rule["path"]).read_bytes()).hexdigest() == rule["sha256"]
    assert config["codeql_query_pack"] == PACK and config["codeql_query_pack_id"] == PACK_ID
    assert config["codeql_pack_files"] == []
    copies = {
        "queries/CommandInjection.ql": "py/command-line-injection",
        "queries/UnsafeShellCommandConstruction.ql": "py/shell-command-constructed-from-input",
    }
    assert config["codeql_queries"] == [*copies, WRAPPER_QUERY]
    assert config["codeql_query_rules"] == {**copies, WRAPPER_QUERY: WRAPPER_RULE}
    for query in copies:
        assert (
            config["codeql_query_sha256"][query]
            == old["codeql_query_sha256"][query.replace("queries/", "Security/CWE-078/")]
        )

    claims = member.rule_claims
    assert claims["version"] == "rule-claims-py-v1"
    expected = copy.deepcopy(before.rule_claims["rules"])
    for rule in expected:
        if rule["tool"] == "codeql" and rule["language"] == "python":
            query = rule["query_path"].replace("Security/CWE-078/", "queries/")
            rule["source"] = f"{PACK}/{query} (byte copy of {rule['source']})"
            rule["query_path"] = query
            rule["query_pack"] = PACK_ID
    assert claims["rules"][: len(expected)] == expected
    added = {rule["rule_id"]: rule for rule in claims["rules"][len(expected) :]}
    assert set(added) == {*B1_RULES, WRAPPER_RULE}
    for rule_id in B1_RULES:
        claim = added[rule_id]
        assert claim["claim_family"] == "audit" and claim["audit_oriented"] is True
        assert (
            claim["definition_sha256"]
            == hashlib.sha256((root / claim["definition_path"]).read_bytes()).hexdigest()
        )
    wrapper = added[WRAPPER_RULE]
    assert wrapper["claim_family"] == "flow" and wrapper["audit_oriented"] is False
    assert wrapper["source_type"] == "unknown" and wrapper["query_pack"] == PACK_ID
    assert wrapper["definition_sha256"] == config["codeql_query_sha256"][WRAPPER_QUERY]

    composite = load_composite_profile(root, MANIFESTS[COMPOSITE])
    previous = load_composite_profile(root, f"profiles/{OLD_COMPOSITE}/profile.json")
    assert composite.composition == previous.composition == "family-composition-v0.3"
    assert composite.review_order == previous.review_order
    assert composite.members[0][1] == member
    assert composite.members[1:] == previous.members[1:]
    assert members_of(composite)[0].profile.profile_id == MEMBER
    expected_manifest = _manifest(OLD_COMPOSITE)
    expected_manifest["profile_id"] = COMPOSITE
    expected_manifest["members"][0].update(profile_id=MEMBER, profile=MANIFESTS[MEMBER])
    expected_manifest["specification"] = f"profiles/{COMPOSITE}/COMPOSITION.md"
    for before_path, after_path in (
        (f"profiles/{OLD_MEMBER}/profile.json", MANIFESTS[MEMBER]),
        (f"profiles/{OLD_COMPOSITE}/COMPOSITION.md", expected_manifest["specification"]),
    ):
        del expected_manifest["files"][before_path]
        expected_manifest["files"][after_path] = hashlib.sha256(
            (root / after_path).read_bytes()
        ).hexdigest()
    assert _manifest(COMPOSITE) == expected_manifest


@pytest.mark.parametrize("name", PREDECESSOR_HASHES)
def test_predecessors_byte_identical(name: str) -> None:
    data = (get_settings().triage_root / f"profiles/{name}/profile.json").read_bytes()
    assert hashlib.sha256(data).hexdigest() == PREDECESSOR_HASHES[name]


def _pipeline(**kwargs: Any) -> PipelineResult:
    root, output = kwargs["repository_root"], kwargs["output"]
    for index, rule in enumerate(kwargs["semgrep_rules"]):
        stage_rule(rule, output / f"rule-{index}.yaml", repository_root=root)
    shutil.copyfile(pinned_file(kwargs["bandit"]["config"], root), output / bandit.STAGED_CONFIG)
    assert kwargs["python_query_pack"] == root / PACK
    snapshot = kwargs["snapshot_sha256"]
    findings = [
        _finding("bandit:0:0", "B605", SINKS[5]["span"], snapshot),
        _finding("bandit:0:1", "B605", SINKS[6]["span"], snapshot),
        _finding("semgrep:0:0", "tmp.dangerous-system-call", SINKS[6]["span"], snapshot),
        _finding("codeql:0:0", "py/command-line-injection", SINKS[7]["args"][0]["span"], snapshot),
        _finding(
            "codeql:0:1",
            WRAPPER_RULE,
            {"startLine": 8, "startColumn": 5, "endLine": 8, "endColumn": 21},
            snapshot,
        ),
        _finding("semgrep:0:1", "tmp.st-py-anyio-process", SINKS[9]["span"], snapshot),
    ]
    step: ProcessRecord = {"status": "completed", "exit_code": 0, "argv": ["scripted-tool"]}
    return PipelineResult(
        status="completed",
        steps={
            name: copy.copy(step)
            for name in ("semgrep", "bandit", "codeql", "semgrep-evidence", "codeql-evidence")
        },
        findings=findings,
        codeql_query_files=kwargs["codeql_query_sha256"],
        codeql_pack_manifest=(root / PACK / "qlpack.yml").read_text(encoding="utf-8"),
    )


@pytest.mark.usefixtures("python_profiles")
@pytest.mark.parametrize("profile", [MEMBER, COMPOSITE])
def test_scan_splits_python_units(engine: Engine, profile: str) -> None:
    storage = FakeStorage()
    scan_id = uuid.UUID(_scan(engine, storage, {"app.py": SOURCE}, profile))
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
        scan = session.get_one(Scan, scan_id)
        artifacts = scan.artifacts
        rows = session.execute(
            select(LocationUnit, UnitAssessment)
            .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
            .where(LocationUnit.scan_id == scan_id)
        ).all()
        stored = {unit.unit_key: (unit, assessment) for unit, assessment in rows}

    def artifact(name: str) -> Any:
        key = artifacts[f"python/{name}.json"]["key"]
        return json.loads(storage.objects[(get_settings().s3_bucket, key)])

    units = {unit["unit_id"]: unit for unit in artifact("units")}
    assert sorted(finding["raw_id"] for finding in artifact("findings")) == sorted(
        raw_id for unit in units.values() for raw_id in unit["raw_finding_ids"]
    )
    assessments = {
        (units[item["unit_id"]]["sink_span"] or units[item["unit_id"]]["reported_region"])[
            "startLine"
        ]: item
        for item in artifact("assessments")
    }
    expected = {5: "reference", 6: "review", 7: "review", 8: "review", 9: "reference"}
    assert assessments.keys() == expected.keys()
    assert stored.keys() == units.keys()
    for line, assessment in assessments.items():
        unit, row = stored[assessment["unit_id"]]
        assert unit.path == "app.py"
        assert row.evidence == assessment
        assert row.disposition == assessment["disposition"] == "review"
        assert row.review_list == assessment["review_list"]["list"] == expected[line]
        assert assessment["review_list"]["version"] == "evidence-list-py-v1"
        assert all(claim["definition_verified"] for claim in assessment["finding_evidence"])
    assert assessments[5]["tools"] == ["bandit"]
    assert assessments[6]["tools"] == ["bandit", "semgrep"]
    for line, rule_id in ((7, "py/command-line-injection"), (8, WRAPPER_RULE)):
        assert assessments[line]["tools"] == ["codeql"]
        assert assessments[line]["review_list"]["corroboration"]["non_audit_flow_rules"] == [
            rule_id
        ]
    # The wrapper is not a built-in sink: its verified flow claim still joins review at U.
    assert assessments[8]["priority"] == "U"
    assert units[assessments[8]["unit_id"]]["sink_span"] is None
    assert assessments[9]["tools"] == ["semgrep"]
    (b1,) = assessments[9]["finding_evidence"]
    assert b1["claim_family"] == "audit" and b1["audit_oriented"] is True
    assert units[assessments[9]["unit_id"]]["sink_kind"] == "anyio.run_process"


def test_worst_case_within_limits() -> None:
    composite = load_composite_profile(get_settings().triage_root, MANIFESTS[COMPOSITE])
    previous = load_composite_profile(
        get_settings().triage_root, f"profiles/{OLD_COMPOSITE}/profile.json"
    )
    assert scan_module.worst_case_seconds(composite) == scan_module.worst_case_seconds(previous)
    assert scan_module.worst_case_seconds(composite) <= scan_module.SOFT_TIME_LIMIT


def test_not_registered() -> None:
    assert MEMBER not in get_settings().scan_profiles
    assert COMPOSITE not in get_settings().scan_profiles
