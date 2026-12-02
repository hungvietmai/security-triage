"""`minimal-v0.2`: `minimal-v0.1` with rule G8 unable to filter (decision of 2026-12-02).

An adversarial review of `minimal-v0.1` (reproductions C0-C3 below) showed that rule G8 was the only
route to "safe on evidence" and that dangerous units passed through it, while it removed one unit
on the fixture and none on third-party snapshots. The new profile has no Semgrep argument-list
evidence, so G8 cannot confirm a proof, and removes NOTHING: on the fixtures (here) and on the
stored sets (the replays of the candidate's notes). `minimal-v0.1` is not edited.

Tools are scripted at the pipeline boundary; the member's scan, the policy step, persistence and
the API are the product's own code.
"""

import json
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from app.core.config import get_settings
from app.scanners import bandit
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import (
    CompositeProfile,
    SafetyPolicySpec,
    ScanProfile,
    load_any_profile,
    load_member_profile,
)
from app.scanners.provenance import pinned_file
from app.scanners.semgrep import stage_rule
from app.triage.sinks_python import locate_python_sinks
from app.workflows.scans.analysis import scan_language
from app.workflows.scans.policy_step import PolicyStep
from tests.workflows.scans.test_policy_scan_task import FIXTURE, scan, units
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

ROOT = get_settings().triage_root
SNAP = "a" * 64
V1_MEMBER = "profiles/command-injection-py-min-v0.1/profile.json"
V2_MEMBER = "profiles/command-injection-py-min-v0.2/profile.json"
V1_MANIFEST_SHA = "1ee7a6dc6fb7e4337435919c649d0036b4f75695bc2f57c66c4fdf4b5be6d084"


def test_minimal_v02_is_v01_with_a_python_member_that_cannot_filter():
    settings = get_settings()
    assert "minimal-v0.2" in settings.scan_profiles
    v1 = load_any_profile(ROOT, settings.scan_profiles["minimal-v0.1"])
    v2 = load_any_profile(ROOT, settings.scan_profiles["minimal-v0.2"])
    assert isinstance(v1, CompositeProfile) and isinstance(v2, CompositeProfile)
    # minimal-v0.1 is not edited: its manifest hash is the one recorded at the freeze.
    assert v1.manifest_sha256 == V1_MANIFEST_SHA
    assert v2.safety_policy == SafetyPolicySpec(version="shared-safety-v1", mode="cautious")
    assert v2.composition == v1.composition

    def members(profile: Any) -> dict[tuple[str, str], str]:
        return {
            (family, language): member.profile_id
            for family, member in profile.members
            for language in member.configs
        }

    changed = {
        k: (a, b)
        for (k, a), b in zip(members(v1).items(), members(v2).values(), strict=True)
        if a != b
    }
    assert changed == {
        ("command-injection", "python"): (
            "command-injection-py-min-v0.1",
            "command-injection-py-min-v0.2",
        )
    }
    py = load_member_profile(ROOT, V2_MEMBER).configs["python"]
    assert "semgrep_evidence" not in py["adjudication"] and "reasons" not in py["adjudication"]


def _finding(raw_id: str, rule_id: str, region: Any, severity: str = "LOW") -> Any:
    return {
        "raw_id": raw_id,
        "tool": raw_id.split(":")[0],
        "snapshot_sha256": SNAP,
        "rule_id": rule_id,
        "reported_path": "app.py",
        "reported_region": dict(region),
        "reported_cwes": ["CWE-78"],
        "message": "command execution",
        "sink_identity": None,
        "mapping_status": "unresolved",
        "technical_verdict": "unresolved",
        "scope_verdict": "unresolved",
        "raw_result": {"properties": {"issue_severity": severity, "issue_confidence": "HIGH"}},
    }


def run_member(
    tmp_path: Path,
    member: str,
    name: str,
    source: str,
    alerts: list[tuple[str, str, str, str]],
    extra: list[tuple[str, str, Any, str]] | None = None,
) -> Any:
    """The member's scan and the policy step; alerts are (raw id, rule, sink kind, severity)."""
    sinks = locate_python_sinks("app.py", source)
    by_kind = {s["sink_kind"]: s for s in sinks}
    outer = next(s for s in sinks if s["sink_kind"] in ("subprocess.run", "subprocess.Popen"))
    findings = [_finding(r, rule, by_kind[kind]["span"], sev) for r, rule, kind, sev in alerts]
    findings += [_finding(r, rule, span, sev) for r, rule, span, sev in extra or []]
    evidence = []
    for index, item in enumerate(outer["args"][0].get("sequence_items", [])):
        evidence.append(_finding(f"semgrep-evidence:e{index}", "x.st-argv-element", item))
        evidence.append(_finding(f"semgrep-evidence:c{index}", "x.st-argv-constant-element", item))
    src, out = tmp_path / name / "source", tmp_path / name / "output"
    src.mkdir(parents=True)
    out.mkdir(parents=True)
    (src / "app.py").write_text(source, encoding="utf-8", newline="")

    def pipeline(**kwargs: Any) -> PipelineResult:
        root = kwargs["repository_root"]
        for index, rule in enumerate(kwargs["semgrep_rules"]):
            stage_rule(rule, out / f"rule-{index}.yaml", repository_root=root)
        shutil.copyfile(pinned_file(kwargs["bandit"]["config"], root), out / bandit.STAGED_CONFIG)
        step = {"status": "completed", "exit_code": 0, "argv": ["tool"]}
        tools = ("semgrep", "codeql", "bandit") + (
            ("semgrep-evidence",) if kwargs.get("semgrep_evidence") is not None else ()
        )
        return PipelineResult(
            status="completed",
            steps={t: dict(step) for t in tools},  # type: ignore[misc]
            findings=json.loads(json.dumps(findings)),
            codeql_query_files=kwargs["codeql_query_sha256"],
            codeql_pack_manifest="name: codeql/queries\n",
            evidence_findings=json.loads(json.dumps(evidence)),
        )

    profile = cast(ScanProfile, load_member_profile(ROOT, member))
    result = scan_language(
        "python",
        profile=profile,
        settings=SimpleNamespace(codeql_home=Path("/opt/codeql"), scanner_workers=1),  # type: ignore[arg-type]
        source=src,
        files=["app.py"],
        output=out,
        snapshot_sha256=SNAP,
        run_pipeline_fn=pipeline,
        invoke_fn=lambda *a, **k: {"status": "completed", "exit_code": 0},  # type: ignore[arg-type]
    )
    step = PolicyStep(
        SafetyPolicySpec(version="shared-safety-v1", mode="cautious"),
        members={"command-injection": profile},
        language="python",
        source=src,
        files=["app.py"],
    )
    decided = step.after_adjudication("command-injection", result, out)
    by_unit = {u["unit_id"]: u for u in decided.units}
    rows: dict[str, Any] = {}
    for assessment in decided.assessments:
        for raw in by_unit[assessment["unit_id"]]["raw_finding_ids"]:
            rows[raw] = assessment["disposition"]
    return rows


C0 = (
    "import subprocess\n\n\ndef whoami():\n"
    '    subprocess.run(["/usr/bin/id", "-u"], cwd="/srv/data", stdin=subprocess.DEVNULL, '
    "check=True)\n"
)
C1 = (
    "import os\nimport subprocess\n\n\ndef whoami(cmd):\n"
    '    subprocess.run(["/usr/bin/id", "-u"], cwd="/srv/data", stdin=subprocess.DEVNULL, '
    "timeout=float(os.popen(cmd).read()))\n"
)
C2 = (
    "import subprocess\n\n\ndef install(upload):\n"
    '    DEVNULL = open(upload, "rb")\n'
    '    subprocess.run(["/usr/bin/tee", "/etc/cron.d/job"], cwd="/", stdin=DEVNULL, check=True)\n'
)
C3 = (
    "import subprocess\n\n\ndef install(data):\n"
    '    proc = subprocess.Popen(["/usr/bin/tee", "/etc/cron.d/job"], cwd="/", stdin=-1)\n'
    "    proc.communicate(data)\n"
)
ENV = (
    "import subprocess\n\n\ndef show():\n"
    '    subprocess.run(["/usr/bin/env"], cwd="/srv/data", stdin=subprocess.DEVNULL, check=True)\n'
)
RUN = ("bandit:0:0", "B603", "subprocess.run", "LOW")
POPEN = ("bandit:0:0", "B603", "subprocess.Popen", "LOW")
CASES = {
    "c0-fixture-shape": (C0, [RUN]),
    "c1-nested-popen-in-timeout": (
        C1,
        [RUN, ("bandit:0:1", "B605", "os.popen", "HIGH")],
    ),
    "c2-devnull-rebound-to-upload": (C2, [RUN]),
    "c3-stdin-minus-one": (C3, [POPEN]),
    "env-inherited-environment": (ENV, [RUN]),
}


@pytest.mark.parametrize("case", sorted(CASES))
def test_minimal_v02_removes_none_of_the_reviewers_cases(tmp_path, case):
    source, alerts = CASES[case]
    rows = run_member(tmp_path, V2_MEMBER, case, source, alerts)
    assert rows and "filtered" not in set(rows.values()), rows


def test_minimal_v01_is_unchanged_it_still_removes_the_one_correct_case(tmp_path):
    source, alerts = CASES["c0-fixture-shape"]
    rows = run_member(tmp_path, V1_MEMBER, "v1c0", source, alerts)
    assert set(rows.values()) == {"filtered"}


def test_minimal_v02_removes_nothing_on_the_fixture(client: TestClient, engine: Engine):
    scan_id = scan(engine, "minimal-v0.2", FIXTURE)
    found = units(client, scan_id)
    assert len(found) >= 5 and not [u for u in found if u["disposition"] == "filtered"]
    served = client.get(f"/api/v1/scans/{scan_id}/policy").json()
    assert served["filtered_counts"] == {
        "on_evidence": 0,
        "under_declared_assumptions": 0,
        "under_recorded_rule_conditions": 0,
        "state_not_derived": 0,
    }
    assert served["profile"] == "minimal-v0.2"
    # The control: the same fixture under minimal-v0.1 removes the one correct unit.
    control = units(client, scan(engine, "minimal-v0.1", FIXTURE))
    assert sum(u["disposition"] == "filtered" for u in control) == 1


@pytest.mark.parametrize(
    "case", ["c1-nested-popen-in-timeout", "c2-devnull-rebound-to-upload", "c3-stdin-minus-one"]
)
def test_g8_default_path_keeps_the_dangerous_cases_s8(tmp_path, case):
    """S8: the same cases through the member that still has G8 (minimal-v0.1's): not filtered."""
    source, alerts = CASES[case]
    rows = run_member(tmp_path, V1_MEMBER, f"s8-{case}", source, alerts)
    assert rows and "filtered" not in set(rows.values()), rows


def test_g8_default_path_keeps_a_unit_with_an_alert_inside_the_call_but_not_at_it_s8(tmp_path):
    """An alert reported inside the proven call (here at `check=True`) is not the call's."""
    source, _ = CASES["c0-fixture-shape"]
    sinks = locate_python_sinks("app.py", source)
    outer = sinks[0]
    inside = next(a for a in outer["args"] if a["keyword"] == "check")["span"]
    findings_alerts = [RUN]
    rows = run_member(
        tmp_path,
        V1_MEMBER,
        "s8-inner",
        source,
        findings_alerts,
        extra=[("semgrep:0:0", "tmp.subprocess-shell-true", inside, "LOW")],
    )
    assert rows and "filtered" not in set(rows.values()), rows
