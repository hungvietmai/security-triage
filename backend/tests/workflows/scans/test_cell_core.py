"""The cell core: a cell that changes nothing writes the member's files byte for byte, and each
switch, the safety policy, the unified list and the merge-off view do what they state.

The scanners are scripted at the pipeline boundary; the sink locator, reconciliation, assessment,
adjudication, review scope and lists are the real code. Synthetic source only.
"""

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from app.core.config import get_settings
from app.scanners import bandit, cells
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import load_member_profile
from app.scanners.provenance import pinned_file
from app.scanners.semgrep import stage_rule
from app.triage import evidence_providers as ep
from app.triage import safety_policy as sp
from app.triage.sinks_python import locate_python_sinks
from app.workflows.scans import cell_core
from app.workflows.scans.analysis import scan_language, scan_language_evidence
from app.workflows.scans.detection import scan_language_detection
from app.workflows.scans.scope_step import scope_and_store
from tests.workflows.scans.fakes import PATH_SOURCE, fake_evidence_pipeline

ROOT = Path(__file__).resolve().parents[4]
FILES = ("run.json", "findings.json", "units.json", "assessments.json")
SNAPSHOT = "5" * 64
# Line 5: a constant argument list (rule G8). Line 6: one element is a parameter (kept).
# Line 7: a literal shell command (rule G2). Line 8: a shell command built from a parameter.
SOURCE = (
    "import os\n"
    "import subprocess\n"
    "\n"
    "def build(tag):\n"
    '    subprocess.run(["git", "describe", "--tags"], check=True)\n'
    '    subprocess.run(["git", "tag", tag], check=True)\n'
    '    os.system("ls -l")\n'
    '    subprocess.run("ls " + tag, shell=True)\n'
)
SINKS = {sink["span"]["startLine"]: sink for sink in locate_python_sinks("app.py", SOURCE)}
FLOW = "profiles/cells/cell-cwe78-python-a2-flow-v0.1/cell.json"
BASE = "profiles/cells/cell-cwe78-python-a2-base-v0.1/cell.json"


def _finding(raw_id: str, rule_id: str, region: Any, severity: str = "HIGH") -> Any:
    return {
        "raw_id": raw_id,
        "tool": raw_id.split(":")[0],
        "snapshot_sha256": SNAPSHOT,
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


def _evidence() -> list[Any]:
    found = []
    for line in (5, 6):
        for index, item in enumerate(SINKS[line]["args"][0].get("sequence_items", [])):
            found.append(_finding(f"semgrep-evidence:{line}e{index}", "x.st-argv-element", item))
            if not (line == 6 and index == 2):
                found.append(
                    _finding(f"semgrep-evidence:{line}c{index}", "x.st-argv-constant-element", item)
                )
    return found


def pipeline(**kwargs: Any) -> PipelineResult:
    """Bandit B603 and B607 on the two argument lists and B605 (rated literal) on the literal
    shell command; a Semgrep audit alert on the built one; Semgrep's argv evidence when asked."""
    output: Path = kwargs["output"]
    root: Path = kwargs["repository_root"]
    scanners = kwargs["scanners"]
    for index, rule in enumerate(kwargs["semgrep_rules"]):
        stage_rule(rule, output / f"rule-{index}.yaml", repository_root=root)
    step = {"status": "completed", "exit_code": 0, "argv": ["tool"]}
    steps = {tool: dict(step) for tool in scanners}
    findings = []
    if "bandit" in scanners:
        shutil.copyfile(
            pinned_file(kwargs["bandit"]["config"], root), output / bandit.STAGED_CONFIG
        )
        for line in (5, 6):
            findings.append(_finding(f"bandit:0:{line}a", "B603", SINKS[line]["span"], "LOW"))
            findings.append(_finding(f"bandit:0:{line}b", "B607", SINKS[line]["span"], "LOW"))
        findings.append(_finding("bandit:0:7a", "B605", SINKS[7]["span"], "LOW"))
    if "semgrep" in scanners:
        findings.append(_finding("semgrep:0:0", "tmp.run.subprocess-shell-true", SINKS[8]["span"]))
    evidence = []
    if kwargs.get("semgrep_evidence") is not None:
        steps["semgrep-evidence"] = dict(step)
        evidence = _evidence()
    if kwargs.get("codeql_evidence") is not None:
        steps["codeql-evidence"] = dict(step)
    return PipelineResult(
        status="completed",
        steps=steps,  # type: ignore[arg-type]
        findings=findings,
        codeql_query_files=kwargs["codeql_query_sha256"],
        codeql_pack_manifest="name: codeql/queries\n",
        evidence_findings=evidence,
    )


def refuse(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError("no tool may run")


def tree(tmp_path: Path) -> tuple[Path, list[str]]:
    source = tmp_path / "source"
    (source / "tests").mkdir(parents=True, exist_ok=True)
    (source / "app.py").write_text(SOURCE, encoding="utf-8")
    return source, ["app.py"]


def member_run(manifest: str, tmp_path: Path, language: str = "python") -> Path:
    """What the member profile writes alone, as the scan task calls it."""
    cell = cells.load_cell(ROOT, manifest)
    source, files = tree(tmp_path)
    output = tmp_path / "member"
    output.mkdir()
    ranked = scan_language(
        language,
        profile=cell.member,  # type: ignore[arg-type]
        settings=get_settings(),
        source=source,
        files=files,
        output=output,
        snapshot_sha256=SNAPSHOT,
        run_pipeline_fn=pipeline,
        invoke_fn=refuse,
    )
    scope_and_store(ranked, cell.member, language=language, folder=output)  # type: ignore[arg-type]
    return output


def cell_run(cell: cells.CellConfig, tmp_path: Path, name: str = "cell", **more: Any) -> Any:
    source, files = tree(tmp_path)
    output = tmp_path / name
    output.mkdir()
    return cell_core.run_cell(
        cell,
        settings=get_settings(),
        source=source,
        files=files,
        output=output,
        snapshot_sha256=SNAPSHOT,
        run_pipeline_fn=pipeline,
        invoke_fn=refuse,
        **more,
    )


def by_line(run: Any) -> dict[int, dict[str, Any]]:
    units = {unit["unit_id"]: unit for unit in run.result.units}
    return {
        units[item["unit_id"]]["sink_span"]["startLine"]: item for item in run.result.assessments
    }


def dispositions(run: Any) -> dict[int, str]:
    return {line: item["disposition"] for line, item in by_line(run).items()}


@pytest.mark.parametrize("manifest", [BASE, FLOW])
def test_an_a2_cell_writes_the_members_four_files_byte_for_byte(tmp_path, manifest):
    member = member_run(manifest, tmp_path)
    run = cell_run(cells.load_cell(ROOT, manifest), tmp_path)
    for name in FILES:
        assert (tmp_path / "cell" / name).read_bytes() == (member / name).read_bytes(), name
    assert dispositions(run) == {5: "filtered", 6: "review", 7: "filtered", 8: "review"}
    assert run.cell_run["a2_equivalent"] is True and run.cell_run["input"] == "fresh"
    assert run.cell_run["evidence_derivation"] is None
    assert run.cell_run["counts"]["filtered"] == 2
    # The sidecars are the only trace of the cell.
    assert (
        json.loads((tmp_path / "cell" / "cell-run.json").read_text(encoding="utf-8"))
        == run.cell_run
    )
    stored = json.loads((tmp_path / "cell" / "contributions.json").read_text(encoding="utf-8"))
    assert stored == run.contributions and len(stored) == len(run.result.units)
    record = next(r for r in stored if r["location"]["start_line"] == 5)
    assert record["evidence"]["state"] == "not_derived"
    assert [e["kind"] for e in record["effects"]] == ["filtered_with_evidence", "merged"]
    assert {f["source_id"] for f in record["found_by"]} == {"bandit"}
    assert {f["level"] for f in record["found_by"]} == {"B1"}


def test_a_stored_run_replays_to_the_same_bytes_without_any_tool(tmp_path):
    stored = member_run(FLOW, tmp_path)
    # The evidence step's SARIF log is what a replay reads its results from.
    results = [
        {
            "ruleId": finding["rule_id"],
            "message": {"text": "x"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": "app.py"},
                        "region": finding["reported_region"],
                    }
                }
            ],
        }
        for finding in _evidence()
    ]
    sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "s"}}, "results": results}]}
    (stored / "semgrep-evidence.sarif").write_text(json.dumps(sarif), encoding="utf-8")
    source, files = tree(tmp_path)
    cell = cells.load_cell(ROOT, FLOW)
    run = cell_core.replay_cell(
        cell,
        settings=get_settings(),
        stored=stored,
        source=source,
        files=files,
        output=tmp_path / "replay",
    )
    for name in FILES:
        assert (tmp_path / "replay" / name).read_bytes() == (stored / name).read_bytes(), name
    assert run.cell_run["input"] == "stored"
    with pytest.raises(cell_core.CellRunError, match="Run folder exists"):
        cell_core.replay_cell(
            cell,
            settings=get_settings(),
            stored=stored,
            source=source,
            files=files,
            output=tmp_path / "replay",
        )
    # The judged configuration C1 as two switches: the same decisions, no CodeQL evidence step.
    c1 = cells.reconfigure(
        cell, cell_id="c1", off=[("rule_family", cells.G1), ("rule_family", cells.G3)]
    )
    switched = cell_core.replay_cell(
        c1,
        settings=get_settings(),
        stored=stored,
        source=source,
        files=files,
        output=tmp_path / "c1",
    )
    assert dispositions(switched) == dispositions(run)
    assert "codeql-evidence" not in switched.result.pipeline.steps
    assert "codeql-evidence" in run.result.pipeline.steps
    assert switched.cell_run["counts"]["kept_by_switch"] == 0


def test_replay_refuses_what_it_cannot_reproduce(tmp_path):
    stored = member_run(FLOW, tmp_path)
    source, files = tree(tmp_path)
    deep = load_member_profile(ROOT, "profiles/command-injection-v0.10/profile.json")
    joern = cells.cell_from_member(
        deep, "python", cell_id="deep", family="command-injection", cwe="CWE-78"
    )
    with pytest.raises(cell_core.CellRunError, match="cannot be replayed"):
        cell_core.replay_cell(
            joern,
            settings=get_settings(),
            stored=stored,
            source=source,
            files=files,
            output=tmp_path / "x",
        )
    detection = cells.load_cell(ROOT, "profiles/cells/cell-cwe89-python-a2-standard-v0.1/cell.json")
    with pytest.raises(cell_core.CellRunError, match="priority member"):
        cell_core.replay_cell(
            detection,
            settings=get_settings(),
            stored=stored,
            source=source,
            files=files,
            output=tmp_path / "y",
        )


def test_the_stored_locator_answers_the_javascript_locator_and_nothing_else(tmp_path):
    stored = tmp_path / "stored"
    stored.mkdir()
    step = {
        "argv": ["semgrep"],
        "status": "partial",
        "exit_code": 0,
        "raw_findings": 3,
        "error": "e",
    }
    (stored / "run.json").write_text(
        json.dumps({"steps": {"sink-locator": step}}), encoding="utf-8"
    )
    (stored / "sink-locator-v0.json").write_text('{"results": []}', encoding="utf-8")
    invoke = cell_core.stored_invoke(stored)
    output = tmp_path / "out"
    output.mkdir()
    record = invoke(["semgrep"], tmp_path, output, "sink-locator-javascript", 10)
    assert record == {"argv": ["semgrep"], "status": "completed", "exit_code": 0}
    assert (output / "sink-locator-v0.json").read_text(encoding="utf-8") == '{"results": []}'
    assert (
        invoke(["semgrep"], tmp_path, stored, "sink-locator-javascript", 10)["status"]
        == "completed"
    )
    with pytest.raises(RuntimeError, match="runs no tool"):
        invoke(["semgrep"], tmp_path, output, "semgrep", 10)


def test_an_exact_switch_lets_the_pinned_code_decide(tmp_path):
    cell = cells.reconfigure(
        cells.load_cell(ROOT, FLOW), cell_id="no-g8", off=[("rule_family", cells.G8)]
    )
    run = cell_run(cell, tmp_path)
    assert dispositions(run) == {5: "review", 6: "review", 7: "filtered", 8: "review"}
    kept = by_line(run)[5]
    # The member's own record says why: the cell layer did not have to veto anything.
    assert kept["adjudication"]["status"] == "kept" and "cell_switch" not in kept
    assert run.cell_run["counts"]["kept_by_switch"] == 0
    assert {"component": "rule_family", "id": cells.G8, "state": "off"}.items() <= next(
        s for s in run.cell_run["switches"] if s["id"] == cells.G8
    ).items()


def test_a_veto_puts_back_what_the_rule_filtered_and_is_labelled_a_veto(tmp_path):
    cell = cells.reconfigure(
        cells.load_cell(ROOT, FLOW), cell_id="no-g2", off=[("rule_family", cells.G2)]
    )
    run = cell_run(cell, tmp_path)
    assert dispositions(run) == {5: "filtered", 6: "review", 7: "review", 8: "review"}
    vetoed = by_line(run)[7]
    assert vetoed["adjudication"]["status"] == "filtered"  # the member's record is untouched
    assert vetoed["cell_switch"] == {
        "decision": "kept",
        "code": "rule_family_off",
        "rules": [cells.G2],
        "mechanism": "veto",
        "previous_disposition": "filtered",
    }
    # The unit is back under review, so the member's list places it like any other.
    assert vetoed["review_list"]["list"] in ("review", "reference")
    record = next(r for r in run.contributions if r["location"]["start_line"] == 7)
    assert record["effects"][-1]["kind"] == "kept_by_switch"
    assert run.cell_run["counts"]["kept_by_switch"] == 1
    assert json.loads((tmp_path / "cell" / "assessments.json").read_text(encoding="utf-8")) == (
        run.result.assessments
    )


def test_a_source_that_is_off_is_removed_before_the_merge(tmp_path):
    cell = cells.reconfigure(
        cells.load_cell(ROOT, FLOW), cell_id="no-bandit", off=[("detection_source", "bandit")]
    )
    run = cell_run(cell, tmp_path)
    # Only Semgrep's alert is left: the units Bandit alone reported are gone.
    assert dispositions(run) == {8: "review"}
    assert {finding["tool"] for finding in run.result.pipeline.findings} == {"semgrep"}
    assert "bandit" not in run.result.pipeline.steps


def test_a_part_of_a_tools_rules_can_be_switched_off(tmp_path):
    base = cells.load_cell(ROOT, FLOW)
    components = cells.components_of(base)
    tool = next(s for s in components["detection_sources"] if s["tool"] == "bandit")
    rest = [rule for rule in tool["rules"] if rule != "B607"]
    components["detection_sources"] = [
        s for s in components["detection_sources"] if s["tool"] != "bandit"
    ] + [
        {**tool, "id": "bandit-rest", "rules": rest},
        {**tool, "id": "bandit-partial-path", "rules": ["B607"], "enabled": False},
    ]
    cell = cells.cell_from_member(
        base.member,
        "python",
        cell_id="split",
        family=base.family,
        cwe=base.cwe,
        components=components,
    )
    run = cell_run(cell, tmp_path)
    assert not any(f["rule_id"] == "B607" for f in run.result.pipeline.findings)
    assert "bandit" in run.result.pipeline.steps
    # The removed alert sat at line 5: the rules decided there on less evidence than the member
    # has, so their filter does not stand. A switch never makes a rule filter more.
    assert dispositions(run) == {5: "review", 6: "review", 7: "filtered", 8: "review"}
    switch = by_line(run)[5]["cell_switch"]
    assert (switch["code"], switch["mechanism"]) == ("detection_source_off_at_unit", "veto")
    gone = run.cell_run["disabled_source_alerts"]
    assert switch["removed_alerts"] == [
        alert["raw_id"] for alert in gone if alert["start_line"] == 5
    ]
    # Every alert of the switched-off source is accounted for in the run record.
    assert gone and {(a["rule_id"], a["source_id"], a["status"]) for a in gone} == {
        ("B607", "bandit-partial-path", "source_disabled")
    }
    assert run.cell_run["counts"]["alerts_of_disabled_sources"] == len(gone)
    assert run.cell_run["counts"]["kept_by_switch"] == 1
    off = next(s for s in run.cell_run["switches"] if s["id"] == "bandit-partial-path")
    assert (off["removed_alerts"], off["ran"]) == (len(gone), True)
    record = next(r for r in run.contributions if r["location"]["start_line"] == 5)
    # A complete run: every file is complete, on every unit.
    assert {r["evidence"]["file_complete"] for r in run.contributions} == {True}
    assert [f["source_id"] for f in record["found_by"]] == ["bandit-rest"]
    assert (record["arm"], run.cell_run["arm"]) == ("A2", "A2")


def test_a_tool_that_is_off_and_did_not_run_lets_no_filter_stand(tmp_path):
    """Where a tool that did not run would have alerted is not known."""
    a2 = cell_run(cells.load_cell(ROOT, FLOW), tmp_path)
    assert "filtered" in dispositions(a2).values()
    decided = cell_core.apply_cell_decisions(
        a2.result, a2.cell, folder=tmp_path, unknown_sources=("codeql",)
    )
    assert not [a for a in decided.assessments if a["disposition"] == "filtered"]
    kept = [a["cell_switch"] for a in decided.assessments if "cell_switch" in a]
    assert kept and {(k["code"], tuple(k["sources"])) for k in kept} == {
        ("detection_source_off_alerts_unknown", ("codeql",))
    }
    # The member's own record is untouched.
    assert [a["adjudication"] for a in decided.assessments] == [
        a["adjudication"] for a in a2.result.assessments
    ]


def test_the_semgrep_threshold_is_that_of_the_run_and_is_recorded(tmp_path):
    threshold = cell_core.semgrep_threshold  # type: ignore[attr-defined]
    assert threshold({"argv": ["semgrep", "scan", "--timeout-threshold", "5"]})[0] == 5
    assert threshold({"argv": ["semgrep", "--timeout-threshold=7", "x"]})[0] == 7
    default = threshold({"argv": ["semgrep", "scan", "--sarif"]})
    assert default[0] == 3 and "default" in default[1]
    # No command line in the record: the threshold of the run is not known, nothing is failed.
    unknown = threshold({"status": "partial"})
    assert unknown[0] == 0 and unknown[1].startswith("unknown")
    run = cell_run(cells.load_cell(ROOT, FLOW), tmp_path)
    reader = run.cell_run["coverage_reader"]
    assert reader["reader"] == "sarif-reader-v2"
    assert set(reader["semgrep_timeout_threshold"]) <= {"semgrep", "semgrep-evidence"}
    assert all(set(v) == {"value", "from"} for v in reader["semgrep_timeout_threshold"].values())


def test_file_coverage_has_three_states_and_unknown_is_never_analysed(tmp_path):
    from types import SimpleNamespace

    unit = {"path": "app.py"}
    steps: Any = SimpleNamespace(
        pipeline=SimpleNamespace(steps={"sink-locator": {"unparsed_files": ["other.py"]}})
    )
    coverage = cell_core._coverage  # type: ignore[attr-defined]
    assert coverage({"bandit": "completed"}, unit, steps, tmp_path, None) == (None, {})
    # A log that is not there, or cannot be read, says nothing: unknown.
    assert coverage({"bandit": "partial"}, unit, steps, tmp_path, None) == (
        None,
        {"bandit": "unknown"},
    )
    (tmp_path / "semgrep.sarif").write_text("{", encoding="utf-8")
    assert coverage({"semgrep": "partial"}, unit, steps, tmp_path, None)[0] is None
    # The project's own locator names every file it could not parse.
    assert coverage({"sink-locator": "partial"}, unit, steps, tmp_path, None) == (
        True,
        {"sink-locator": "analysed"},
    )
    assert coverage({"sink-locator": "partial"}, {"path": "other.py"}, steps, tmp_path, None) == (
        False,
        {"sink-locator": "failed"},
    )
    # One step that knows the file and one that does not: unknown as a whole.
    both = {"sink-locator": "partial", "bandit": "partial"}
    assert coverage(both, unit, steps, tmp_path, None) == (
        None,
        {"sink-locator": "analysed", "bandit": "unknown"},
    )


class Conditional:
    """A test provider: G8 units are conditionally safe under a trusted PATH; G2 has a gap."""

    name = "test-provider"

    def derive(
        self, assessment: Any, *, steps: Any, file_analysed: Any, context: Any = None
    ) -> sp.UnitEvidence:
        rules = sp.filtering_rules(assessment)
        literal = cells.G2 in rules
        return sp.UnitEvidence(
            unit_id=assessment["unit_id"],
            rule_decision=sp.rule_decision_of(assessment),
            rules=rules,
            state=sp.NOT_ENOUGH_EVIDENCE if literal else sp.CONDITIONAL,
            assumptions=()
            if literal
            else (sp.TypedAssumption("program_search_path", "runtime", "git", True),),
            gaps=("shell_text_not_classified",) if literal else (),
            proof_stored=True,
            command_recorded=True,
            program_classified=True,
            steps=dict(steps),
            file_analysed=file_analysed,
        )


def policy_cell(mode: str, **more: Any) -> cells.CellConfig:
    threat: dict[str, Any] = {"mode": mode}
    if mode == "trusted-environment":
        threat["assumptions"] = [{"id": "program_search_path", "basis": "test statement"}]
    return cells.reconfigure(
        cells.load_cell(ROOT, FLOW),
        cell_id=f"policy-{mode}",
        arm="A3",
        threat_model=threat,
        safety_policy="shared-safety-v1",
        **more,
    )


def test_the_cautious_mode_keeps_conditional_units_and_shows_their_assumptions(tmp_path):
    run = cell_run(policy_cell("cautious"), tmp_path, provider=Conditional())
    assert dispositions(run) == {5: "review", 6: "review", 7: "review", 8: "review"}
    conditional = by_line(run)[5]["cell_policy"]
    assert (conditional["decision"], conditional["code"]) == (
        "kept",
        "conditionally_safe_kept_in_cautious_mode",
    )
    assert conditional["assumptions"][0]["id"] == "program_search_path"
    assert conditional["steps"] == {"semgrep-evidence": "completed", "sink-locator": "completed"}
    assert conditional["derivation"] == "test-provider"
    assert by_line(run)[7]["cell_policy"]["code"] == "not_enough_evidence"
    assert "cell_policy" not in by_line(run)[6]  # the rules kept it: the policy has no say
    assert run.cell_run["counts"]["kept_by_policy"] == 2
    assert run.cell_run["evidence_derivation"] == "test-provider"
    states = {r["location"]["start_line"]: r["evidence"]["state"] for r in run.contributions}
    assert states == {
        5: "conditional",
        6: "not_applicable",
        7: "not_enough_evidence",
        8: "not_applicable",
    }


def test_the_trusted_mode_filters_only_under_declared_assumptions(tmp_path):
    run = cell_run(policy_cell("trusted-environment"), tmp_path, provider=Conditional())
    assert dispositions(run) == {5: "filtered", 6: "review", 7: "review", 8: "review"}
    assert by_line(run)[5]["cell_policy"]["code"] == "conditionally_safe_under_declared_assumptions"
    assert by_line(run)[5]["cell_policy"]["assumptions"][0]["basis"] == "test statement"
    # Not enough evidence is kept in both modes.
    assert by_line(run)[7]["cell_policy"]["decision"] == "kept"


def test_the_cells_own_provider_reads_the_stored_proofs_and_the_call(tmp_path):
    """CWE-78 Python with its real provider: `git` is in no table of the classifier, `ls` is a
    direct program found through the search path and run by the platform's shell."""
    cautious = cell_run(policy_cell("cautious"), tmp_path)
    assert set(dispositions(cautious).values()) == {"review"}
    assert cautious.cell_run["evidence_derivation"] == "command-evidence-py-v3"
    assert cautious.cell_run["threat_model"]["analysis_assumptions"] == "blocking"
    unknown = by_line(cautious)[5]["cell_policy"]
    assert (unknown["code"], unknown["state"]) == ("program_not_classified", "not_enough_evidence")
    # The provider read the call again: the proof stored none of these keywords.
    channels = unknown["proofs"][0]["channels"]
    assert {name: channel["state"] for name, channel in channels.items()} == {
        "cwd": "not_passed",
        "stdin": "not_passed",
        "input": "not_passed",
    }
    shell = by_line(cautious)[7]["cell_policy"]
    assert (shell["code"], shell["state"]) == (
        "conditionally_safe_kept_in_cautious_mode",
        "conditional",
    )
    # The shell text (rule G2) records no `cwd` or `stdin`: the call passes neither, so the
    # decision now names both inherited channels as conditions (candidate int2, monotone).
    assert sorted(a["id"] for a in shell["assumptions"]) == [
        "program_search_path",
        "shell_runtime",
        "standard_input_inherited",
        "working_directory_inherited",
    ]
    # A trusted PATH alone does not cover the shell the platform chooses.
    one = cell_run(policy_cell("trusted-environment"), tmp_path, name="one")
    assert dispositions(one)[7] == "review"
    assert by_line(one)[7]["cell_policy"]["code"] == "assumption_not_declared"
    both = cells.reconfigure(
        cells.load_cell(ROOT, FLOW),
        cell_id="policy-two-assumptions",
        arm="A3",
        threat_model={
            "mode": "trusted-environment",
            "assumptions": [
                {"id": "program_search_path", "basis": "test statement"},
                {"id": "shell_runtime", "basis": "test statement"},
            ],
        },
        safety_policy="shared-safety-v1",
    )
    # The two inherited channels of the shell text are conditions too (candidate int2).
    two_only = cell_run(both, tmp_path, name="two-only")
    assert dispositions(two_only)[7] == "review"
    assert by_line(two_only)[7]["cell_policy"]["code"] == "assumption_not_declared"
    four = cells.reconfigure(
        cells.load_cell(ROOT, FLOW),
        cell_id="policy-four-assumptions",
        arm="A3",
        threat_model={
            "mode": "trusted-environment",
            "assumptions": [
                {"id": "program_search_path", "basis": "test statement"},
                {"id": "shell_runtime", "basis": "test statement"},
                {"id": "working_directory_inherited", "basis": "test statement"},
                {"id": "standard_input_inherited", "basis": "test statement"},
            ],
        },
        safety_policy="shared-safety-v1",
    )
    two = cell_run(four, tmp_path, name="two")
    assert dispositions(two) == {5: "review", 6: "review", 7: "filtered", 8: "review"}
    assert by_line(two)[7]["cell_policy"]["code"] == "conditionally_safe_under_declared_assumptions"


def test_a_registered_provider_is_the_cells_provider(tmp_path):
    ep.register("command-injection", "python", Conditional())
    try:
        run = cell_run(policy_cell("cautious"), tmp_path)
    finally:
        ep.unregister("command-injection", "python")
    assert run.cell_run["evidence_derivation"] == "test-provider"


def test_knowledge_of_a_confirmed_site_keeps_it_and_the_checker_lists_filtered_ones(tmp_path):
    cell = policy_cell("trusted-environment")
    confirmed = cell_run(
        cell,
        tmp_path,
        provider=Conditional(),
        confirmed=lambda unit: (unit.get("sink_span") or {}).get("startLine") == 5,
    )
    assert by_line(confirmed)[5]["cell_policy"]["code"] == "confirmed_flaw_site"
    assert dispositions(confirmed)[5] == "review"
    # A replay is not told the sites; the checker lists what ended filtered instead.
    blind = cell_run(cell, tmp_path, name="blind", provider=Conditional())
    site = [{"path": "app.py", "start_line": 5, "end_line": 5}]
    assert [v["start_line"] for v in sp.confirmed_site_violations(blind.contributions, site)] == [5]
    assert sp.confirmed_site_violations(confirmed.contributions, site) == []


def test_the_unified_list_ranks_every_unit_under_review_and_moves_none(tmp_path):
    unified = cells.reconfigure(
        cells.load_cell(ROOT, FLOW), cell_id="unified", list_policy=cells.UNIFIED_LIST
    )
    run = cell_run(unified, tmp_path)
    lists: dict[int, Any] = {line: item.get("review_list") for line, item in by_line(run).items()}
    assert lists[5] is None and lists[7] is None  # filtered units have no entry
    assert (lists[6]["version"], lists[6]["list"], lists[6]["rank"]) == (
        "unified-rank-v1",
        "review",
        1,
    )
    assert run.cell_run["counts"]["reference"] == 0
    # With the cautious policy every unit is kept and ranked; the conditional one comes last.
    cautious = cell_run(
        policy_cell("cautious", list_policy=cells.UNIFIED_LIST),
        tmp_path,
        name="cautious",
        provider=Conditional(),
    )
    ranks = {line: item["review_list"]["rank"] for line, item in by_line(cautious).items()}
    assert sorted(ranks.values()) == [1, 2, 3, 4]
    tiers = {line: item["priority"] for line, item in by_line(cautious).items()}
    if tiers[5] == tiers[6]:
        assert ranks[5] > ranks[6]
    record = next(r for r in cautious.contributions if r["location"]["start_line"] == 5)
    assert record["list"]["policy"] == "unified-rank-v1" and record["list"]["rank"] == ranks[5]
    assert any(
        r["code"] == "conditionally_safe_under_assumptions" for r in record["list"]["rank_reasons"]
    )


def test_the_split_stays_available_and_no_list_removes_it(tmp_path):
    split = cell_run(cells.load_cell(ROOT, FLOW), tmp_path)
    # evidence-list-py-v2 keeps py-v1's entry on a complete run.
    assert by_line(split)[6]["review_list"]["version"] == "evidence-list-py-v1"
    none = cell_run(
        cells.reconfigure(cells.load_cell(ROOT, FLOW), cell_id="none", list_policy=cells.NO_LIST),
        tmp_path,
        name="none",
    )
    assert all("review_list" not in item for item in none.result.assessments)
    assert dispositions(none) == dispositions(split)


def test_the_merge_off_view_has_one_unit_per_alert_and_keeps_the_decisions(tmp_path):
    merged = cell_run(cells.load_cell(ROOT, FLOW), tmp_path)
    cell = cells.reconfigure(cells.load_cell(ROOT, FLOW), cell_id="merge-off", merge=False)
    run = cell_run(cell, tmp_path, name="split")
    alerts = sum(len(unit["raw_finding_ids"]) for unit in merged.result.units)
    assert len(run.result.units) == alerts > len(merged.result.units)
    assert {u["merged_unit_id"] for u in run.result.units} == {
        u["unit_id"] for u in merged.result.units
    }
    by_merged = {item["unit_id"]: item["disposition"] for item in merged.result.assessments}
    assert all(by_merged[i["merged_unit_id"]] == i["disposition"] for i in run.result.assessments)
    assert all(r["merge"]["applied"] is False for r in run.contributions)
    assert (
        json.loads((tmp_path / "split" / "units.json").read_text(encoding="utf-8"))
        == run.result.units
    )


def test_the_review_scope_switch(tmp_path):
    source = tmp_path / "source" / "tests"
    source.mkdir(parents=True)
    scoped = cell_run(cells.load_cell(ROOT, FLOW), tmp_path)
    off = cell_run(
        cells.reconfigure(cells.load_cell(ROOT, FLOW), cell_id="scope-off", review_scope=False),
        tmp_path,
        name="off",
    )
    assert dispositions(off) == dispositions(scoped)
    assert off.contributions[0]["scope"] == {"scope": None, "out_of_scope": False}
    assert scoped.contributions[0]["scope"]["scope"] == "review-scope-v1"


def test_a_cell_needs_a_member_of_its_family(tmp_path):
    cell = cells.load_cell(ROOT, FLOW)
    foreign = cells.cell_from_member(
        cell.member, "python", cell_id="x", family="ssrf", cwe="CWE-918"
    )
    with pytest.raises(cell_core.CellRunError, match="not a member of family"):
        cell_run(foreign, tmp_path)
    unknown = cells.cell_from_member(cell.member, "python", cell_id="x", family="nope", cwe="CWE-0")
    with pytest.raises(cell_core.CellRunError, match="Unknown analysis family"):
        cell_run(unknown, tmp_path, name="unknown")
    wrong_kind = cells.cell_from_member(
        cell.member, "python", cell_id="x", family="sql-injection", cwe="CWE-89"
    )
    with pytest.raises(cell_core.CellRunError, match="cannot assess"):
        cell_core.check_cell_family(wrong_kind, {cell.member.profile_id: "sql-injection"})
    # A registered candidate's member is accepted although families.py does not know it yet.
    cell_core.check_cell_family(
        cells.cell_from_member(
            cell.member, "python", cell_id="x", family="command-injection", cwe="c"
        ),
        {"some-candidate-v0.1": "command-injection"},
    )


# ------------------------------------------------------- detection and safety-evidence members


def ssrf_pipeline(**kwargs: Any) -> PipelineResult:
    region = {"startLine": 2, "startColumn": 1, "endLine": 2, "endColumn": 20}
    finding: Any = {
        **_finding("codeql:0:0", "py/full-ssrf", region),
        "reported_cwes": ["CWE-918"],
    }
    step = {"status": "completed", "exit_code": 0, "argv": ["codeql"]}
    return PipelineResult(
        status="completed",
        steps={"codeql": step},  # type: ignore[dict-item]
        findings=[finding],
        codeql_query_files=kwargs["codeql_query_sha256"],
        codeql_pack_manifest="name: codeql/python-queries\n",
    )


def test_a_detection_member_runs_through_the_same_entry_point(tmp_path):
    member = load_member_profile(ROOT, "profiles/ssrf-v0.1/profile.json")
    source, files = tree(tmp_path)
    alone = tmp_path / "alone"
    alone.mkdir()
    scan_language_detection(
        "python",
        profile=member,  # type: ignore[arg-type]
        family="ssrf",
        settings=get_settings(),
        source=source,
        output=alone,
        snapshot_sha256=SNAPSHOT,
        run_pipeline_fn=ssrf_pipeline,
        invoke_fn=refuse,
        files=files,
    )
    cell = cells.cell_from_member(member, "python", cell_id="ssrf", family="ssrf", cwe="CWE-918")
    output = tmp_path / "cell"
    output.mkdir()
    common: dict[str, Any] = {
        "settings": get_settings(),
        "source": source,
        "files": files,
        "snapshot_sha256": SNAPSHOT,
        "run_pipeline_fn": ssrf_pipeline,
        "invoke_fn": refuse,
    }
    run = cell_core.run_cell(cell, output=output, **common)
    for name in FILES:
        assert (output / name).read_bytes() == (alone / name).read_bytes(), name
    assert run.cell_run["counts"] == {
        "units": 1,
        "review": 1,
        "reference": 0,
        "filtered": 0,
        "out_of_scope": 0,
        "kept_by_policy": 0,
        "kept_by_switch": 0,
        "filtered_on_evidence": 0,
        "filtered_under_declared_assumptions": 0,
        "filtered_under_recorded_rule_conditions": 0,
        "filtered_by_member_state_not_derived": 0,
        "alerts_of_disabled_sources": 0,
    }
    assert run.contributions[0]["found_by"][0]["rule_id"] == "py/full-ssrf"
    # A cautious, unified cell of a family that filters nothing: every unit kept and ranked.
    policy = cells.reconfigure(
        cell,
        cell_id="ssrf-cautious",
        threat_model={"mode": "cautious"},
        safety_policy="shared-safety-v1",
        list_policy=cells.UNIFIED_LIST,
    )
    ranked = tmp_path / "ranked"
    ranked.mkdir()
    again = cell_core.run_cell(policy, output=ranked, **common)
    assert again.result.assessments[0]["review_list"]["rank"] == 1
    assert again.contributions[0]["evidence"]["state"] == "not_applicable"
    none = tmp_path / "none"
    none.mkdir()
    stripped = cell_core.run_cell(
        cells.reconfigure(cell, cell_id="ssrf-none", list_policy=cells.NO_LIST),
        output=none,
        **common,
    )
    assert "review_list" not in stripped.result.assessments[0]


def test_a_safety_evidence_member_is_kept_by_the_policy_and_by_its_veto(tmp_path):
    member = load_member_profile(ROOT, "profiles/path-traversal-v0.2/profile.json")
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text(PATH_SOURCE, encoding="utf-8")
    common: dict[str, Any] = {
        "settings": get_settings(),
        "source": source,
        "files": ["app.py"],
        "snapshot_sha256": SNAPSHOT,
        "run_pipeline_fn": fake_evidence_pipeline(),
        "invoke_fn": refuse,
    }
    alone = tmp_path / "alone"
    alone.mkdir()
    scan_language_evidence(
        "python",
        profile=member,  # type: ignore[arg-type]
        settings=get_settings(),
        source=source,
        output=alone,
        snapshot_sha256=SNAPSHOT,
        run_pipeline_fn=fake_evidence_pipeline(),
        invoke_fn=refuse,
    )
    cell = cells.cell_from_member(
        member, "python", cell_id="path", family="path-traversal", cwe="CWE-22"
    )

    def run(variant: cells.CellConfig, name: str) -> Any:
        output = tmp_path / name
        output.mkdir()
        return cell_core.run_cell(variant, output=output, **common)

    same = run(cell, "same")
    for name in FILES:
        assert (tmp_path / "same" / name).read_bytes() == (alone / name).read_bytes(), name
    filtered = [a for a in same.result.assessments if a["disposition"] == "filtered"]
    assert len(filtered) == 1
    vetoed = run(cells.reconfigure(cell, cell_id="v", off=[("rule_family", cells.G1)]), "veto")
    assert vetoed.cell_run["counts"]["filtered"] == 0
    assert vetoed.cell_run["counts"]["kept_by_switch"] == 1
    cautious = run(
        cells.reconfigure(
            cell, cell_id="c", threat_model={"mode": "cautious"}, safety_policy="shared-safety-v1"
        ),
        "cautious",
    )
    kept = [a for a in cautious.result.assessments if "cell_policy" in a]
    assert [a["cell_policy"]["code"] for a in kept] == ["conditionally_safe_kept_in_cautious_mode"]
    # The containment rule carries its assumption about links; nothing stored discharges it.
    shown = {a["id"]: a["blocking"] for a in kept[0]["cell_policy"]["assumptions"]}
    assert shown == {
        "library_model": True,
        "filesystem_links_trusted": True,
        "working_directory_trusted": True,
    }
    assert cautious.cell_run["evidence_derivation"] == "path-evidence-py-v2"
    assert cautious.cell_run["counts"]["filtered"] == 0
    trusted = run(
        cells.reconfigure(
            cell,
            cell_id="t",
            threat_model={
                "mode": "trusted-environment",
                "analysis_assumptions": "recorded",
                "assumptions": [
                    {"id": "filesystem_links_trusted", "basis": "test statement"},
                    {"id": "working_directory_trusted", "basis": "test statement"},
                ],
            },
            safety_policy="shared-safety-v1",
        ),
        "trusted",
    )
    assert trusted.cell_run["counts"]["filtered"] == 1
    assert trusted.cell_run["threat_model"]["analysis_assumptions"] == "recorded"
    assert json.loads((tmp_path / "cautious" / "assessments.json").read_text(encoding="utf-8")) == (
        cautious.result.assessments
    )
