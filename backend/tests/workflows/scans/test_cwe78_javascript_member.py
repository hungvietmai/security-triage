"""The JavaScript/TypeScript side of command-injection-v0.11 and v0.12, alone and in the scan modes
multi-cwe-v0.26 and multi-cwe-v0.27 (since 2026-11-26).

v0.11 is command-injection-v0.9 whose JavaScript config adds four project Semgrep rules, names
sink locator v2 and declares the review scope. The scans below hold one file twice, in `lib/run.js`
and in `test/run.js`: a promisified `exec` of a destructured member, which only locator v2 locates
and only a project rule reports, and a plain `exec` that ESLint reports.

The scanners and the locator are scripted at their process boundary and answer only what a
profile's config asks of them: the project rule's alert when its rule file is among the staged
rules, the promisified call when the locator file is v2. Snapshot handling, the locator's reader,
the merge, rule claims, the priority policy, adjudication, the scope step and persistence are the
real code. The source is synthetic.

command-injection-v0.12, the member of the deep-review mode, is the Python config of v0.10 with the
JavaScript config of v0.11. The last test scans the Python fixture of test_cwe78_review_scope with
each new profile and with the one it replaces: Python is decided as before.
"""

import hashlib
import json
import shutil
import uuid
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.scanners import eslint
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import CompositeProfile, ScanProfile, load_any_profile
from app.scanners.provenance import pinned_file
from app.scanners.semgrep import stage_rule
from app.workflows.scans import task as scan_module
from tests.workflows.scans import test_cwe78_review_scope as python_scope
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_families import STEP
from tests.workflows.scans.test_legacy_golden import fixed_archive
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

SOURCE = (
    "const { promisify } = require('util');\n"
    "const { exec } = require('child_process');\n"
    "const run = promisify(exec);\n"
    "async function tag(name) {\n"
    "  await run('git tag ' + name);\n"
    "}\n"
    "function list(dir, done) {\n"
    "  exec('ls ' + dir, done);\n"
    "}\n"
)
CODE, TEST = "lib/run.js", "test/run.js"
PROMISIFIED, COMMAND, PLAIN = (
    "run('git tag ' + name)",
    "'git tag ' + name",
    "exec('ls ' + dir, done)",
)
PROMISIFIED_LINE, PLAIN_LINE = 5, 8
PACK = "rules/semgrep/command-injection-js-v0.1"
PROJECT_RULES = {
    "promisified-exec.yaml": "st-js-promisified-exec",
    "spawn-shell-variable.yaml": "st-js-spawn-shell-variable",
    "spawn-cmd-shell.yaml": "st-js-spawn-cmd-shell",
    "execfile-shell.yaml": "st-js-execfile-shell",
}
OUTSIDE = "out_of_scope"
SCOPE_DECISION = "S1_OUTSIDE_REVIEW_SCOPE"
# Provenance every assessment records about the profile that made it.
PROVENANCE = ("rule_claims_version", "rule_claims_sha256", "spec_sha256")


def _position(offset: int) -> dict[str, int]:
    before = SOURCE[:offset]
    return {
        "line": before.count("\n") + 1,
        "col": len(before.rsplit("\n", 1)[-1]) + 1,
        "offset": offset,
    }


def _span(text: str) -> dict[str, int]:
    start, end = _position(SOURCE.index(text)), _position(SOURCE.index(text) + len(text))
    return {
        "startLine": start["line"],
        "startColumn": start["col"],
        "endLine": end["line"],
        "endColumn": end["col"],
    }


def _finding(raw_id: str, rule_id: str, path: str, text: str, snapshot: str) -> Any:
    return {
        "raw_id": raw_id,
        "tool": raw_id.split(":")[0],
        "snapshot_sha256": snapshot,
        "rule_id": rule_id,
        "reported_path": path,
        "reported_region": _span(text),
        "reported_cwes": ["CWE-78"],
        "message": "command injection",
        "sink_identity": None,
        "mapping_status": "unresolved",
        "technical_verdict": "unresolved",
        "scope_verdict": "unresolved",
        "raw_result": {},
    }


def _pipeline(**kwargs: Any) -> PipelineResult:
    """ESLint on the plain call; the project rule on the promisified one when its file is staged."""
    output: Path = kwargs["output"]
    snapshot: str = kwargs["snapshot_sha256"]
    root: Path = kwargs["repository_root"]
    for index, rule in enumerate(kwargs["semgrep_rules"]):
        stage_rule(rule, output / f"rule-{index}.yaml", repository_root=root)
    shutil.copyfile(pinned_file(kwargs["eslint"]["config"], root), output / eslint.STAGED_CONFIG)
    step = {"status": "completed", "exit_code": 0, "argv": ["tool"]}
    steps = {"semgrep": dict(step), "codeql": dict(step), "eslint": dict(step)}
    staged = {rule["path"] for rule in kwargs["semgrep_rules"]}
    findings = []
    for number, path in enumerate((CODE, TEST)):
        findings.append(
            _finding(f"eslint:0:{number}", "security/detect-child-process", path, PLAIN, snapshot)
        )
        if f"{PACK}/promisified-exec.yaml" in staged:
            findings.append(
                _finding(
                    f"semgrep:4:{number}", "tmp.st-js-promisified-exec", path, COMMAND, snapshot
                )
            )
    if kwargs.get("semgrep_evidence") is not None:
        steps["semgrep-evidence"] = dict(step)
    return PipelineResult(
        status="completed",
        steps=steps,  # type: ignore[arg-type]
        findings=findings,
        codeql_query_files=kwargs["codeql_query_sha256"],
        codeql_pack_manifest="name: codeql/queries\n",
        evidence_findings=[],
    )


def _locator(argv: Any, cwd: Path, output: Path, name: str, timeout: float, env: Any = None) -> Any:
    """What the locator file named in `argv` finds: v1 the plain call, v2 the promisified too."""
    rule = Path(str(argv[argv.index("--config") + 1])).name
    version = "v2" if rule.startswith("sink-locator-v2-") else "v1"
    located = [(f"sink-locator-{version}-child-process-destructured", PLAIN)]
    if version == "v2":
        located.append(("sink-locator-v2-child-process-promisified-binding", PROMISIFIED))
    results = [
        {
            "check_id": f"rules.{check}",
            "path": path,
            "start": _position(SOURCE.index(call)),
            "end": _position(SOURCE.index(call) + len(call)),
        }
        for path in (CODE, TEST)
        for check, call in located
    ]
    (output / "sink-locator-v0.json").write_text(json.dumps({"results": results}), encoding="utf-8")
    return {"status": "completed", "exit_code": 0}


def _empty_pass(**kwargs: Any) -> tuple[Any, list[Any], bool]:
    """Another member's CodeQL pass on the shared database that reports nothing."""
    (kwargs["output"] / f"{kwargs['name']}.sarif").write_text('{"runs": []}\n', encoding="utf-8")
    return dict(STEP), [], True


def _member_pass(tool: str, **kwargs: Any) -> tuple[Any, list[Any], bool]:
    """Another member's Semgrep pass on the same source that reports nothing."""
    (kwargs["output"] / f"{kwargs['name']}.sarif").write_text('{"runs": []}\n', encoding="utf-8")
    return {**STEP, "raw_findings": 0}, [], True


def _scan(engine: Engine, profile: str) -> dict[tuple[str, int], Any]:
    """Run one scan; return its CWE-78 assessments keyed by (path, start line of the unit)."""
    storage = FakeStorage()
    archive = fixed_archive({CODE: SOURCE, TEST: SOURCE})
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name=f"JavaScript member {profile}")
        session.add(project)
        session.flush()
        snapshot = SourceSnapshot(
            project_id=project.id,
            bucket="sources",
            object_key="snapshots/s.tgz",
            sha256=hashlib.sha256(archive).hexdigest(),
            status="ready",
        )
        session.add(snapshot)
        session.flush()
        scan = Scan(snapshot_id=snapshot.id, config={"profile": profile})
        session.add(scan)
        session.commit()
        scan_id: uuid.UUID = scan.id
    status = scan_module.execute_scan(
        scan_id,
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=_pipeline,
        invoke_fn=_locator,
        analyze_fn=_empty_pass,
        pass_fn=_member_pass,
    )
    assert status == "completed"
    with Session(engine) as session:
        artifacts = session.get_one(Scan, scan_id).artifacts
    bucket = get_settings().s3_bucket

    def stored(name: str) -> Any:
        # A composite scan's own files hold every family's units; here only CWE-78 has alerts.
        return json.loads(storage.objects[(bucket, artifacts[f"javascript/{name}"]["key"])])

    units = {unit["unit_id"]: unit for unit in stored("units.json")}
    findings = stored("findings.json")
    # Every alert is kept, in exactly one unit.
    assert sorted(f["raw_id"] for f in findings) == sorted(
        raw for unit in units.values() for raw in unit["raw_finding_ids"]
    )
    by_place = {}
    for assessment in stored("assessments.json"):
        unit = units[assessment["unit_id"]]
        span = unit["sink_span"] or unit["reported_region"]
        by_place[(unit["path"], span["startLine"])] = {**assessment, "unit": unit}
    return by_place


def _load(profile: str) -> Any:
    settings = get_settings()
    return load_any_profile(settings.triage_root, settings.scan_profiles[profile])


def _decision(assessment: Any) -> dict[str, Any]:
    return {key: assessment[key] for key in ("priority", "decision_id", "disposition", "tools")}


def test_the_member_is_v0_9_plus_the_javascript_changes() -> None:
    new, old = _load("command-injection-v0.11"), _load("command-injection-v0.9")
    assert isinstance(new, ScanProfile) and isinstance(old, ScanProfile)
    assert new.configs["python"] == old.configs["python"]
    assert new.policy == old.policy and new.policy_sha256 == old.policy_sha256
    assert old.sink_locators["javascript"].name == "sink-locator-v1-javascript.yaml"
    assert new.sink_locators["javascript"].name == "sink-locator-v2-javascript.yaml"

    javascript, before = new.configs["javascript"], old.configs["javascript"]
    changed = {
        key for key in javascript.keys() | before.keys() if javascript.get(key) != before.get(key)
    }
    assert changed == {"config_id", "purpose", "review_scope", "semgrep_rules"}
    assert javascript["review_scope"] == "review-scope-v1" and "review_scope" not in before
    # The upstream rules keep their place, so their staged files keep their names.
    count = len(before["semgrep_rules"])
    assert javascript["semgrep_rules"][:count] == before["semgrep_rules"]
    added = [rule["path"] for rule in javascript["semgrep_rules"][count:]]
    assert added == [f"{PACK}/{name}" for name in PROJECT_RULES]

    # Rule claims v4: every entry of v3, then one audit entry per project rule, pinned by its file.
    claims, earlier = new.rule_claims, old.rule_claims
    assert claims["version"] == "rule-claims-v4" and earlier["version"] == "rule-claims-v3"
    assert claims["rules"][: len(earlier["rules"])] == earlier["rules"]
    entries = claims["rules"][len(earlier["rules"]) :]
    assert [entry["rule_id"] for entry in entries] == list(PROJECT_RULES.values())
    for entry, name in zip(entries, PROJECT_RULES, strict=True):
        data = (new.root / PACK / name).read_bytes()
        assert entry["definition_sha256"] == hashlib.sha256(data).hexdigest()
        assert entry["tool"] == "semgrep" and entry["language"] == "javascript"
        assert entry["claim_family"] == "audit" and entry["audit_oriented"] is True
        assert entry["source_type"] == "unknown"
        assert new.semgrep_rule_ids[f"{PACK}/{name}"] == entry["rule_id"]


def test_v0_11_locates_and_reports_the_promisified_call_and_scopes_test_code(
    engine: Engine,
) -> None:
    result = _scan(engine, "command-injection-v0.11")
    assert set(result) == {
        (CODE, PROMISIFIED_LINE),
        (CODE, PLAIN_LINE),
        (TEST, PROMISIFIED_LINE),
        (TEST, PLAIN_LINE),
    }
    reported = result[(CODE, PROMISIFIED_LINE)]
    assert reported["unit"]["mapping_status"] == "mapped"
    assert reported["unit"]["sink_kind"] == "child_process.exec"
    assert reported["unit"]["sink_span"] == _span(PROMISIFIED)
    (claim,) = reported["finding_evidence"]
    assert claim["canonical_rule_id"] == "st-js-promisified-exec"
    assert claim["definition_verified"] is True
    assert claim["claim_family"] == "audit" and claim["audit_oriented"] is True
    assert claim["rule_claims_version"] == "rule-claims-v4"
    # An audit claim alone: under review, never in the first tiers.
    assert reported["disposition"] == "review" and reported["priority"] == "P3"
    assert result[(CODE, PLAIN_LINE)]["disposition"] == "review"

    for line in (PROMISIFIED_LINE, PLAIN_LINE):
        inside, outside = result[(CODE, line)], result[(TEST, line)]
        assert outside["disposition"] == OUTSIDE
        assert outside["decision_id"] == SCOPE_DECISION
        assert outside["review_scope"]["scope"] == "review-scope-v1"
        # The scope moves the unit; it does not rank, merge or adjudicate it differently.
        assert outside["priority"] == inside["priority"]
        assert outside["adjudication"] == inside["adjudication"]
        assert outside["unit"]["sink_kind"] == inside["unit"]["sink_kind"]


def test_v0_9_reads_javascript_as_before(engine: Engine) -> None:
    old, new = _scan(engine, "command-injection-v0.9"), _scan(engine, "command-injection-v0.11")
    # No project rule, no v2 form, no scope for JavaScript: only ESLint's two units, both in review.
    assert set(old) == {(CODE, PLAIN_LINE), (TEST, PLAIN_LINE)}
    assert {item["disposition"] for item in old.values()} == {"review"}
    # The unit both profiles have outside test code is the same unit with the same decision.
    before, after = old[(CODE, PLAIN_LINE)], new[(CODE, PLAIN_LINE)]
    assert before["unit"] == after["unit"]
    assert _decision(before) == _decision(after)
    different = {key for key in before.keys() | after.keys() if before.get(key) != after.get(key)}
    assert different <= {*PROVENANCE, "finding_evidence"}
    assert before["rule_claims_version"] == "rule-claims-v3"
    assert after["rule_claims_version"] == "rule-claims-v4"


def test_multi_cwe_v0_26_is_v0_21_with_the_new_member() -> None:
    new, old = _load("multi-cwe-v0.26"), _load("multi-cwe-v0.21")
    assert isinstance(new, CompositeProfile) and isinstance(old, CompositeProfile)
    assert new.composition == old.composition and new.review_order == old.review_order
    assert [family for family, _ in new.members] == [family for family, _ in old.members]
    assert new.members[0][1].profile_id == "command-injection-v0.11"
    assert old.members[0][1].profile_id == "command-injection-v0.9"
    for (_, member), (_, before) in zip(new.members[1:], old.members[1:], strict=True):
        assert member.manifest_sha256 == before.manifest_sha256


def test_the_deep_member_is_v0_10_for_python_and_v0_11_for_javascript() -> None:
    deep = _load("command-injection-v0.12")
    python, javascript = _load("command-injection-v0.10"), _load("command-injection-v0.11")
    assert isinstance(deep, ScanProfile)
    assert deep.configs["python"] == python.configs["python"]
    assert deep.configs["javascript"] == javascript.configs["javascript"]
    assert deep.sink_locators == javascript.sink_locators
    assert deep.rule_claims_sha256 == javascript.rule_claims_sha256
    assert deep.policy_sha256 == python.policy_sha256 == javascript.policy_sha256
    assert deep.semgrep_rule_ids == javascript.semgrep_rule_ids


def test_multi_cwe_v0_27_is_v0_22_with_the_new_member() -> None:
    new, old = _load("multi-cwe-v0.27"), _load("multi-cwe-v0.22")
    assert isinstance(new, CompositeProfile) and isinstance(old, CompositeProfile)
    assert new.composition == old.composition and new.review_order == old.review_order
    assert [family for family, _ in new.members] == [family for family, _ in old.members]
    assert new.members[0][1].profile_id == "command-injection-v0.12"
    assert old.members[0][1].profile_id == "command-injection-v0.10"
    for (_, member), (_, before) in zip(new.members[1:], old.members[1:], strict=True):
        assert member.manifest_sha256 == before.manifest_sha256


@pytest.mark.usefixtures("standard_pack")
@pytest.mark.parametrize(
    ("member", "composite"),
    [
        ("command-injection-v0.11", "multi-cwe-v0.26"),
        ("command-injection-v0.12", "multi-cwe-v0.27"),
    ],
)
def test_the_composite_decides_cwe_78_as_the_member_alone(
    engine: Engine, member: str, composite: str
) -> None:
    alone, together = _scan(engine, member), _scan(engine, composite)
    assert set(alone) == set(together)
    for place, assessment in alone.items():
        assert _decision(together[place]) == _decision(assessment)
        assert together[place]["unit"]["sink_kind"] == assessment["unit"]["sink_kind"]


def test_the_deep_member_reads_javascript_as_v0_11(engine: Engine) -> None:
    deep, standard = (
        _scan(engine, "command-injection-v0.12"),
        _scan(engine, "command-injection-v0.11"),
    )
    assert set(deep) == set(standard)
    for place, assessment in standard.items():
        assert _decision(deep[place]) == _decision(assessment)
        assert deep[place]["unit"] == assessment["unit"]
        assert deep[place]["adjudication"] == assessment["adjudication"]


@pytest.mark.usefixtures("standard_pack")
@pytest.mark.parametrize(
    ("new", "old"),
    [
        ("command-injection-v0.11", "command-injection-v0.9"),
        ("command-injection-v0.12", "command-injection-v0.10"),
        ("multi-cwe-v0.26", "multi-cwe-v0.21"),
        ("multi-cwe-v0.27", "multi-cwe-v0.22"),
    ],
)
def test_python_is_decided_as_by_the_profile_it_replaces(
    client: TestClient, engine: Engine, new: str, old: str
) -> None:
    # The Python fixture of the review-scope test: units in code and in test code, some filtered.
    after = python_scope._by_place(python_scope._units(client, python_scope._scan(engine, new)))
    before = python_scope._by_place(python_scope._units(client, python_scope._scan(engine, old)))
    assert set(after) == set(before) and after
    assert {unit["disposition"] for unit in after.values()} >= {"review", OUTSIDE}
    for place, unit in before.items():
        for key in ("unit_key", "priority", "disposition", "filter_rule", "sink_kind"):
            assert after[place][key] == unit[key], (place, key)
