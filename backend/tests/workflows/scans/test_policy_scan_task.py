"""The minimal candidate `minimal-v0.1` in the product path: scan task, persistence, API.

Scripted tools at their boundary (the fixture of test_constant_origin_scan); the scan task, the
composite scan, the safety-policy step, the dossier, persistence and the HTTP API are the
product's own code.

- The profile is an ordinary composite profile with one more key, `safety_policy`; it names the
  member the decision gives each weakness group, and its two command-injection members run the
  configuration that ran end to end in the trial.
- A scan of any other profile never meets the policy step: no key in any answer, 404 on both
  endpoints.
- A scan of `minimal-v0.1` keeps what the evidence does not carry, says why, and gives EVERY
  stored unit an evidence dossier.
- The scan path does not import the cell layer.
"""

import dataclasses
import hashlib
import json
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.scanners import cells
from app.scanners.profile import CompositeProfile, SafetyPolicySpec, load_any_profile
from app.triage import dossier
from app.triage.sinks_python import locate_python_sinks
from app.workers.celery_app import celery_app  # noqa: F401  (registers the task)
from app.workflows.scans import task as scan_task
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_constant_origin_scan import ARGV, HOSTNAME, SOURCE, pipeline
from tests.workflows.scans.test_cwe78_members_composite import _empty_member_pass, _empty_pass
from tests.workflows.scans.test_legacy_golden import fixed_archive
from tests.workflows.scans.test_per_reason_scan import _finding
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

DEFAULT = "multi-cwe-v0.26"
MINIMAL = "minimal-v0.1"
BACKEND = Path(__file__).resolve().parents[3]
# One more call than the shared fixture: the same program with its channels fixed in the call.
PROVEN = len(SOURCE.splitlines()) + 1
FIXTURE = SOURCE + (
    '    subprocess.run(["/usr/bin/id", "-u"], cwd="/srv", stdin=subprocess.DEVNULL)\n'
)


def no_tool(*args: Any, **kwargs: Any) -> Any:
    """Every process a member starts on its own (Pyright of the SQL value step) is absent."""
    return {"status": "failed", "error": "no tool in this test"}


def tools(source: str) -> Any:
    """The shared scripted tools, plus Bandit's alert and Semgrep's argument-list evidence for
    the call this file adds."""
    base = pipeline()
    sinks = {s["span"]["startLine"]: s for s in locate_python_sinks("app.py", source)}

    def run(**kwargs: Any) -> Any:
        result = base(**kwargs)
        if PROVEN not in sinks:
            return result
        snapshot = kwargs["snapshot_sha256"]
        extra = [_finding("bandit:0:10a", "B603", sinks[PROVEN]["span"], snapshot)]
        evidence = list(result.evidence_findings)
        if kwargs.get("semgrep_evidence") is not None:
            for index, item in enumerate(sinks[PROVEN]["args"][0]["sequence_items"]):
                for rule in ("x.st-argv-element", "x.st-argv-constant-element"):
                    evidence.append(
                        _finding(f"semgrep-evidence:{rule}:p{index}", rule, item, snapshot)
                    )
        return dataclasses.replace(
            result, findings=[*result.findings, *extra], evidence_findings=evidence
        )

    return run


def profile() -> CompositeProfile:
    settings = get_settings()
    loaded = load_any_profile(settings.triage_root, settings.scan_profiles[MINIMAL])
    assert isinstance(loaded, CompositeProfile)
    return loaded


def scan(engine: Engine, profile_id: str, source: str = SOURCE) -> str:
    storage = FakeStorage()
    archive = fixed_archive({"app.py": source})
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name=f"policy {profile_id}")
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
        record = Scan(snapshot_id=snapshot.id, config={"profile": profile_id})
        session.add(record)
        session.commit()
        scan_id: uuid.UUID = record.id
    status = scan_task.execute_scan(
        scan_id,
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=tools(source),
        invoke_fn=no_tool,
        analyze_fn=_empty_pass,
        pass_fn=_empty_member_pass,
    )
    if status != "completed":
        with Session(engine) as session:
            raise AssertionError(session.get_one(Scan, scan_id).error_message)
    return str(scan_id)


def units(client: TestClient, scan_id: str) -> list[dict[str, Any]]:
    page = client.get(f"/api/v1/scans/{scan_id}/units", params={"limit": 100}).json()
    return sorted(page["items"], key=lambda unit: (unit["path"], unit["start_line"]))


def dossiers(client: TestClient, scan_id: str) -> dict[int, dict[str, Any]]:
    out = {}
    for unit in units(client, scan_id):
        answer = client.get(f"/api/v1/scans/{scan_id}/units/{unit['id']}/dossier")
        assert answer.status_code == 200, answer.text
        out[unit["start_line"]] = answer.json()
    return out


# ----------------------------------------------------------------------------- the profile


def test_the_minimal_profile_is_an_ordinary_composite_with_a_safety_policy():
    settings = get_settings()
    assert (
        MINIMAL in settings.scan_profiles
        and settings.scan_profile != settings.scan_profiles[MINIMAL]
    )
    assert not hasattr(settings, "scan_cell_profiles")
    loaded = profile()
    assert loaded.safety_policy == SafetyPolicySpec(version="shared-safety-v1", mode="cautious")
    # No other registered profile names a policy: their scans never meet the step.
    for name, manifest in settings.scan_profiles.items():
        other = load_any_profile(settings.triage_root, manifest)
        if name not in (MINIMAL, "minimal-v0.2", "minimal-v0.3"):
            assert getattr(other, "safety_policy", None) is None, name
    members = {
        (family, language): member.profile_id
        for family, member in loaded.members
        for language in member.configs
    }
    assert members == {
        ("command-injection", "python"): "command-injection-py-min-v0.1",
        ("command-injection", "javascript"): "command-injection-js-min-v0.1",
        ("path-traversal", "python"): "path-traversal-v0.5",
        ("path-traversal", "javascript"): "path-traversal-js-v0.4",
        # The decision for this group: the member whose list is rooted in the base tool.
        ("sql-injection", "python"): "sql-injection-v0.10",
        ("sql-injection", "javascript"): "sql-injection-v0.4",
        ("cross-site-scripting", "javascript"): "cross-site-scripting-v0.1",
        ("ssrf", "python"): "ssrf-v0.1",
        ("ssrf", "javascript"): "ssrf-v0.1",
    }


def test_the_list_rule_of_each_weakness_group_is_the_one_decided():
    lists: dict[tuple[str, str], Any] = {}
    for family, member in profile().members:
        for language, config in member.configs.items():
            value = getattr(member, "value_evidence", None)
            lists[(family, language)] = config.get("review_list") or (
                value.review_list if value is not None and language in value.languages else None
            )
    assert lists == {
        ("command-injection", "python"): "evidence-list-py-v2",
        ("command-injection", "javascript"): "evidence-list-v2",
        ("sql-injection", "python"): "bandit-base-list-v1",
        # One list: these members have no list rule.
        ("sql-injection", "javascript"): None,
        ("path-traversal", "python"): None,
        ("path-traversal", "javascript"): None,
        ("cross-site-scripting", "javascript"): None,
        ("ssrf", "python"): None,
        ("ssrf", "javascript"): None,
    }


def test_the_two_command_members_run_the_configuration_that_ran_in_the_trial():
    """Their language configs, and everything else a member loads (call locator, policy, rule
    claims, pinned rules), equal the effective members of the trial's minimal cells."""
    settings = get_settings()
    loaded = {
        language: member
        for family, member in profile().members
        if family == "command-injection"
        for language in member.configs
    }
    members = {language: member.configs[language] for language, member in loaded.items()}
    own = {"profile_id", "manifest_sha256", "specification_sha256", "configs"}
    for language in ("python", "javascript"):
        cell = cells.load_cell(
            settings.triage_root, f"profiles/cells/cell-cwe78-{language}-minimal-v0.1/cell.json"
        )
        ran = dict(cell.effective_member.configs[language])
        mine = dict(members[language])
        for key in ("config_id", "purpose"):
            ran.pop(key), mine.pop(key)
        assert mine == ran, language
        for field in dataclasses.fields(cell.effective_member):
            if field.name not in own:
                assert getattr(loaded[language], field.name) == getattr(
                    cell.effective_member, field.name
                ), (language, field.name)
    assert loaded["javascript"].sink_locators["javascript"]  # type: ignore[union-attr]
    python = members["python"]["adjudication"]
    assert "codeql_evidence" not in python and "dead_code_rule" not in python["semgrep_evidence"]
    assert "argv_element_rule" in python["semgrep_evidence"]
    assert not members["javascript"].get("adjudication")


def test_a_profile_names_only_the_cautious_mode():
    from app.scanners.profile import ProfileError, _safety_policy

    assert _safety_policy(None) is None
    for raw in (
        {"version": "shared-safety-v1", "mode": "trusted-environment"},
        {"version": "shared-safety-v2", "mode": "cautious"},
        {"version": "shared-safety-v1"},
        {"version": "shared-safety-v1", "mode": "cautious", "assumptions": []},
        "cautious",
    ):
        try:
            _safety_policy(raw)
        except ProfileError:
            continue
        raise AssertionError(f"accepted: {raw!r}")


# ------------------------------------------------------------------------- the scan path


def test_a_scan_of_another_profile_never_meets_the_policy_step(client: TestClient, engine: Engine):
    scan_id = scan(engine, DEFAULT)
    assert client.get(f"/api/v1/scans/{scan_id}/policy").status_code == 404
    for unit in units(client, scan_id):
        detail = client.get(f"/api/v1/scans/{scan_id}/units/{unit['id']}").json()
        assert not {"policy_decision", "dossier"} & set(detail)
        answer = client.get(f"/api/v1/scans/{scan_id}/units/{unit['id']}/dossier")
        assert answer.status_code == 404
    with Session(engine) as session:
        stored = session.get_one(Scan, uuid.UUID(scan_id))
        assert "safety_policy" not in stored.config
        text = json.dumps(stored.config)
        assert "dossier" not in text and "policy_decision" not in text


def test_the_minimal_profile_keeps_what_the_evidence_does_not_carry(
    client: TestClient, engine: Engine
):
    scan_id = scan(engine, MINIMAL, FIXTURE)
    found = {unit["start_line"]: unit for unit in units(client, scan_id)}
    shown = dossiers(client, scan_id)
    assert set(shown) == set(found) and len(found) >= 5
    # `["git", "describe"]`: a program no table names. The rule proposed to filter; kept.
    git = shown[ARGV]
    assert found[ARGV]["disposition"] == "review"
    decision = git["dossier"]["decision"]
    assert decision["rule_proposal"] == {
        "decision": "filter",
        "rules": ["G8_CONSTANT_ARGV"],
        "kept_because": [],
    }
    assert (decision["final"], decision["differs_from_rule_proposal"]) == ("review", True)
    assert decision["policy"] == {
        "version": "shared-safety-v1",
        "mode": "cautious",
        "decision": "kept",
        "code": "program_not_classified",
        "state": "not_enough_evidence",
        "evidence_state": "not_enough_evidence",
    }
    assert git["policy_decision"]["previous_disposition"] == "filtered"
    # An absolute program with both channels constants in the call: safe on evidence, filtered,
    # and every claim of the removal is traceable to a line.
    proven = shown[PROVEN]
    assert found[PROVEN]["disposition"] == "filtered"
    assert proven["dossier"]["decision"]["policy"]["code"] == "safe_on_evidence"
    kinds = {(item["kind"], item["line"]) for item in proven["dossier"]["code_evidence"]}
    assert {("constant", PROVEN), ("channel_value", PROVEN), ("alert_region", PROVEN)} <= kinds
    assert dossier.traceable(proven["dossier"]["code_evidence"])
    assert proven["dossier"]["coverage"]["state"] == "complete"
    served = client.get(f"/api/v1/scans/{scan_id}/policy").json()
    assert (served["profile"], served["policy"], served["mode"]) == (
        MINIMAL,
        "shared-safety-v1",
        "cautious",
    )
    filtered = sum(unit["disposition"] == "filtered" for unit in found.values())
    assert served["filtered_counts"] == {
        "on_evidence": filtered,
        "under_declared_assumptions": 0,
        "under_recorded_rule_conditions": 0,
        "state_not_derived": 0,
    }
    assert filtered == 1
    assert served["rule_proposals"] == served["kept_by_policy"] + filtered
    assert sum(served["states"].values()) == served["rule_proposals"]
    assert served["languages"]["python"]["families"]["command-injection"]["units"] == len(found)


def test_every_stored_unit_has_a_dossier_with_its_eight_parts(client: TestClient, engine: Engine):
    scan_id = scan(engine, MINIMAL, FIXTURE)
    shown = dossiers(client, scan_id)
    for line, answer in shown.items():
        record = answer["dossier"]
        assert record["schema"] == "evidence-dossier-v1" and set(dossier.PARTS) <= set(record)
        assert (record["family"], record["language"], record["member"]) == (
            "command-injection",
            "python",
            "command-injection-py-min-v0.1",
        )
        # Present for every unit, whatever was decided.
        for part in ("sources", "location", "code_evidence", "coverage", "priority", "decision"):
            assert dossier.present(record, part), (line, part)
        assert record["location"]["path"] == "app.py" and record["location"]["start_line"] == line
        # Every item of code evidence names a file of the snapshot and a line.
        assert all(
            item["path"] == "app.py" and isinstance(item["line"], int)
            for item in record["code_evidence"]
        )
        assert record["coverage"]["steps"] and record["coverage"]["file_complete"] is True
        assert record["priority"]["list_rule"] == "evidence-list-py-v1" or line == PROVEN
    # Conditions and assumptions are empty where no rule proposed anything, by design.
    kept = shown[HOSTNAME]["dossier"]
    if kept["decision"]["rule_proposal"]["decision"] == "keep":
        assert kept["assumptions"] == []
    # The member's own record is untouched: it still says what the rules proposed.
    unit = next(u for u in units(client, scan_id) if u["start_line"] == ARGV)
    detail = client.get(f"/api/v1/scans/{scan_id}/units/{unit['id']}").json()
    assert detail["adjudication"]["status"] == "filtered"


def test_the_scan_path_does_not_import_the_cell_layer():
    code = (
        "import sys\n"
        "import app.main\n"
        "import app.workers.celery_app\n"
        "import app.workflows.scans.task\n"
        "print([name for name in sys.modules if name.endswith(('.cells', '.cell_core', "
        "'.cell_variants', '.unified_list', '.candidates', '.contribution'))])\n"
    )
    out = subprocess.run(  # noqa: S603 (this interpreter, this repository's own package)
        [sys.executable, "-c", code], cwd=BACKEND, capture_output=True, text=True, check=True
    )
    assert out.stdout.strip() == "[]", out.stdout
