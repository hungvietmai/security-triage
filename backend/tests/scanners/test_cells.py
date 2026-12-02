"""Cell configurations: the pinned cells load, a manifest cannot misdescribe its member, and
every switch takes effect by the mechanism it states."""

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from app.scanners import cells
from app.scanners.profile import (
    PRIMARY_PER_LANGUAGE,
    DetectionProfile,
    load_member_profile,
)
from app.triage import adjudicate

ROOT = Path(__file__).resolve().parents[3]
CELLS = ROOT / "profiles" / "cells"
A2_CELLS = {
    "cell-cwe78-python-a2-base-v0.1": ("command-injection-v0.9", "python"),
    "cell-cwe78-python-a2-flow-v0.1": ("command-injection-py-v0.3", "python"),
    "cell-cwe78-python-a2-deep-v0.1": ("command-injection-v0.12", "python"),
    "cell-cwe78-javascript-a2-base-v0.1": ("command-injection-v0.11", "javascript"),
    "cell-cwe78-javascript-a2-flow-v0.1": ("command-injection-js-v0.2", "javascript"),
    "cell-cwe89-python-a2-standard-v0.1": ("sql-injection-v0.4", "python"),
    "cell-cwe89-python-a2-deep-v0.1": ("sql-injection-v0.5", "python"),
}
POLICY_CELLS = {
    "cell-cwe78-python-cautious-v0.1": "cautious",
    "cell-cwe78-javascript-cautious-v0.1": "cautious",
    "cell-cwe89-python-cautious-v0.1": "cautious",
    "cell-cwe78-python-trusted-example-v0.1": "trusted-environment",
}
PY_FLOW = "profiles/cells/cell-cwe78-python-a2-flow-v0.1/cell.json"
JS_FLOW = "profiles/cells/cell-cwe78-javascript-a2-flow-v0.1/cell.json"


def manifest_of(cell_id: str) -> str:
    return f"profiles/cells/{cell_id}/cell.json"


def flow() -> cells.CellConfig:
    return cells.load_cell(ROOT, PY_FLOW)


def state(cell: cells.CellConfig, component: str, identifier: str) -> tuple[str, str]:
    (switch,) = [s for s in cell.switches if (s.component, s.id) == (component, identifier)]
    return switch.state, switch.mechanism


def adjudication(cell: cells.CellConfig) -> dict[str, Any]:
    config: dict[str, Any] = cell.effective_member.configs[cell.language]
    return dict(config.get("adjudication") or {})


def test_every_cell_folder_is_one_of_the_known_cells():
    folders = {path.name for path in CELLS.iterdir() if path.is_dir()}
    # The cells that mirror the product's default composite, one per member and language.
    product = {
        f"cell-{cwe}-{language}-{kind}-p26-v0.1"
        for kind in ("a2", "cautious", "trusted")
        for cwe, language in (
            ("cwe78", "python"),
            ("cwe78", "javascript"),
            ("cwe22", "python"),
            ("cwe22", "javascript"),
            ("cwe89", "python"),
            ("cwe89", "javascript"),
            ("cwe79", "javascript"),
            ("cwe918", "python"),
            ("cwe918", "javascript"),
        )
    }
    assert folders == {
        *A2_CELLS,
        *POLICY_CELLS,
        *product,
        "cells-a2-v0.1",
        "cells-a2-v0.2",
        "cells-a3-cautious-v0.1",
        "cells-a3-trusted-example-v0.1",
        "cell-cwe78-python-minimal-v0.1",
        "cell-cwe78-javascript-minimal-v0.1",
        "cells-minimal-v0.1",
    }
    for cell_id in sorted(product):
        cell = cells.load_cell(ROOT, f"profiles/cells/{cell_id}/cell.json")
        assert cell.a2_equivalent == ("-a2-" in cell_id)
        if "-cautious-" in cell_id:
            assert cell.threat_model.mode == "cautious" and cell.list_policy == cells.MEMBER_LIST
            assert cell.threat_model.analysis_assumptions == "blocking"


@pytest.mark.parametrize("cell_id", sorted(A2_CELLS))
def test_an_a2_cell_is_its_member_as_measured(cell_id):
    cell = cells.load_cell(ROOT, manifest_of(cell_id))
    member_id, language = A2_CELLS[cell_id]
    assert (cell.member.profile_id, cell.language, cell.arm) == (member_id, language, "A2")
    assert cell.a2_equivalent and not cell.silenced_rules and not cell.disabled_sources
    # Nothing is switched: the effective member IS the loaded member, not a copy.
    assert cell.effective_member is cell.member
    assert list(cell.member.configs) == [language]
    stored = load_member_profile(ROOT, cell.member_manifest)
    assert cell.member.manifest_sha256 == stored.manifest_sha256
    assert cell.member.configs[language] == stored.configs[language]
    assert all(source.level == "B1" for source in cell.sources)
    # The manifest declares exactly what the member runs.
    declared = json.loads((ROOT / manifest_of(cell_id)).read_text(encoding="utf-8"))["components"]
    assert (
        declared
        == cells.describe_components(cell.member, language)
        == cells.components_of(cell) | {"threat_model": {"mode": "as-measured"}}
    )


@pytest.mark.parametrize("cell_id", sorted(POLICY_CELLS))
def test_a_policy_cell_names_the_shared_policy_and_its_mode(cell_id):
    cell = cells.load_cell(ROOT, manifest_of(cell_id))
    assert cell.safety_policy == "shared-safety-v1" and not cell.a2_equivalent
    assert cell.threat_model.mode == POLICY_CELLS[cell_id]
    if cell.threat_model.mode == "trusted-environment":
        assert [a.id for a in cell.threat_model.assumptions] == ["program_search_path"]
        assert all(a.basis for a in cell.threat_model.assumptions)
    else:
        assert cell.threat_model.assumptions == () and cell.list_policy == cells.UNIFIED_LIST


def test_the_python_config_of_the_present_standard_member_is_the_base_cells_config():
    present = load_member_profile(ROOT, "profiles/command-injection-v0.11/profile.json")
    base = cells.load_cell(ROOT, manifest_of("cell-cwe78-python-a2-base-v0.1"))
    assert present.configs["python"] == base.member.configs["python"]


def test_rule_names_are_those_of_the_adjudicator():
    assert (cells.G1, cells.G2, cells.G3, cells.G4, cells.G5, cells.G8, cells.G9) == (
        adjudicate.CODEQL_SAFETY_EVIDENCE,
        adjudicate.LITERAL_COMMAND,
        adjudicate.SEMGREP_DEAD_BRANCH,
        adjudicate.JS_CONSTANT_COMMAND,
        adjudicate.JS_CONSTANT_OR_NUMERIC_COMMAND,
        adjudicate.CONSTANT_ARGV,
        adjudicate.CONSTANT_ORIGIN,
    )


def test_the_members_components_are_read_from_its_config():
    found = flow().components
    assert [s.tool for s in found.sources] == ["semgrep", "bandit", "codeql"]
    assert found.steps == ("semgrep-evidence", "codeql-evidence")
    assert [r.id for r in found.rules] == [cells.G1, cells.G3, cells.G2, cells.G8]
    assert (found.review_scope, found.review_list) == ("review-scope-v1", "evidence-list-py-v2")
    codeql = found.sources[2]
    assert "st/cwe-78-py/wrapper-call-site" in codeql.rules and len(codeql.rules) == 3
    deep = load_member_profile(ROOT, "profiles/command-injection-v0.10/profile.json")
    assert [r.id for r in cells.derive_components(deep, "python").rules][-1] == cells.G9
    assert cells.derive_components(deep, "python").steps[-1] == cells.JOERN_CONFIRM
    javascript = cells.load_cell(ROOT, JS_FLOW).components
    assert [r.id for r in javascript.rules] == [cells.G4]
    assert [s.tool for s in javascript.sources] == ["semgrep", "eslint", "codeql"]
    g5 = load_member_profile(ROOT, "profiles/command-injection-v0.4/profile.json")
    assert cells.G5 in [r.id for r in cells.derive_components(g5, "javascript").rules]
    with pytest.raises(cells.CellError, match="does not configure"):
        cells.derive_components(deep, "ruby")


def test_the_composite_assembles_one_cell_per_family_and_language():
    composite = cells.load_cell_composite(ROOT, "profiles/cells/cells-a2-v0.1/cells.json")
    assert [(c.family, c.language) for c in composite.cells] == [
        ("command-injection", "python"),
        ("command-injection", "javascript"),
        ("sql-injection", "python"),
    ]
    assert composite.cell_for("sql-injection", "python") is composite.cells[2]
    assert composite.cell_for("ssrf", "python") is None
    profile = composite.composite_profile()
    assert profile.composition == PRIMARY_PER_LANGUAGE
    assert [(family, member.profile_id) for family, member in profile.members] == [
        ("command-injection", "command-injection-v0.9"),
        ("command-injection", "command-injection-v0.11"),
        ("sql-injection", "sql-injection-v0.4"),
    ]
    assert sorted(profile.configs) == ["javascript", "python"]


# ---------------------------------------------------------------------------------- switches


def test_g1_off_removes_its_key_and_the_step_that_only_it_reads():
    cell = cells.reconfigure(flow(), cell_id="x", off=[("rule_family", cells.G1)])
    assert state(cell, "rule_family", cells.G1) == (cells.OFF, cells.EXACT_KEY)
    assert state(cell, "evidence_step", "codeql-evidence") == (cells.OFF, cells.EXACT_KEY)
    assert "codeql_evidence" not in adjudication(cell)
    assert cell.silenced_rules == {cells.G1} and not cell.a2_equivalent
    # The member the cell was loaded with is untouched.
    assert "codeql_evidence" in cell.member.configs["python"]["adjudication"]


def test_the_judged_c1_configuration_is_two_switches():
    cell = cells.reconfigure(
        flow(), cell_id="c1", off=[("rule_family", cells.G1), ("rule_family", cells.G3)]
    )
    evidence = adjudication(cell)["semgrep_evidence"]
    assert "codeql_evidence" not in adjudication(cell)
    assert not {"baseline_rule", "evidence_rule", "dead_code_rule"} & set(evidence)
    # Rule G8 still reads the Semgrep evidence step, so the step stays.
    assert {"argv_element_rule", "argv_constant_rule"} <= set(evidence)
    assert state(cell, "evidence_step", "semgrep-evidence") == (cells.ON, cells.NONE)
    assert state(cell, "rule_family", cells.G8) == (cells.ON, cells.NONE)


def test_a_rule_whose_evidence_step_is_off_fails_closed():
    cell = cells.reconfigure(flow(), cell_id="x", off=[("evidence_step", "semgrep-evidence")])
    assert state(cell, "rule_family", cells.G3)[0] == cells.FAIL_CLOSED
    assert state(cell, "rule_family", cells.G8) == (cells.FAIL_CLOSED, cells.EXACT_KEY)
    assert state(cell, "rule_family", cells.G1) == (cells.ON, cells.NONE)
    assert "semgrep_evidence" not in adjudication(cell)
    assert {cells.G3, cells.G8} <= cell.silenced_rules


def test_a_rule_whose_second_source_is_off_fails_closed():
    cell = cells.reconfigure(flow(), cell_id="x", off=[("detection_source", "bandit")])
    assert state(cell, "detection_source", "bandit") == (cells.OFF, cells.EXACT_INPUT)
    assert state(cell, "rule_family", cells.G2) == (cells.FAIL_CLOSED, cells.VETO)
    config = cell.effective_member.configs["python"]
    assert config["scanners"] == ["semgrep", "codeql"] and "bandit" not in config


def test_a_detection_source_that_is_off_takes_its_evidence_step_with_it():
    codeql = cells.reconfigure(flow(), cell_id="x", off=[("detection_source", "codeql")])
    assert state(codeql, "evidence_step", "codeql-evidence")[0] == cells.OFF
    assert state(codeql, "rule_family", cells.G1)[0] == cells.FAIL_CLOSED
    assert "codeql" not in codeql.effective_member.configs["python"]["scanners"]
    semgrep = cells.reconfigure(flow(), cell_id="y", off=[("detection_source", "semgrep")])
    assert state(semgrep, "evidence_step", "semgrep-evidence")[0] == cells.OFF
    assert state(semgrep, "rule_family", cells.G8)[0] == cells.FAIL_CLOSED
    assert semgrep.effective_member.configs["python"]["semgrep_rules"] == []


def test_a_rule_without_a_key_is_switched_off_by_a_veto_and_says_so():
    cell = cells.reconfigure(flow(), cell_id="x", off=[("rule_family", cells.G2)])
    assert state(cell, "rule_family", cells.G2) == (cells.OFF, cells.VETO)
    # A veto changes no key: the member runs as it is and the cell layer acts afterwards.
    assert cell.effective_member is cell.member and cell.silenced_rules == {cells.G2}


def test_g4_and_its_semgrep_step_switch_as_one_unit():
    javascript = cells.load_cell(ROOT, JS_FLOW)
    rule_off = cells.reconfigure(javascript, cell_id="x", off=[("rule_family", cells.G4)])
    assert state(rule_off, "evidence_step", "semgrep-evidence") == (cells.OFF, cells.EXACT_KEY)
    assert "semgrep_evidence" not in adjudication(rule_off)
    step_off = cells.reconfigure(
        javascript, cell_id="y", off=[("evidence_step", "semgrep-evidence")]
    )
    assert state(step_off, "rule_family", cells.G4)[0] == cells.FAIL_CLOSED


def test_joern_and_g9_are_switches_of_the_deep_member():
    deep = load_member_profile(ROOT, "profiles/command-injection-v0.10/profile.json")
    base = cells.cell_from_member(
        deep, "python", cell_id="deep", family="command-injection", cwe="CWE-78"
    )
    assert base.a2_equivalent and base.member_manifest == ""
    no_joern = cells.reconfigure(base, cell_id="x", off=[("evidence_step", cells.JOERN_CONFIRM)])
    assert state(no_joern, "rule_family", cells.G9) == (cells.FAIL_CLOSED, cells.EXACT_KEY)
    assert "constant_origin" not in adjudication(no_joern)
    no_g9 = cells.reconfigure(base, cell_id="y", off=[("rule_family", cells.G9)])
    assert state(no_g9, "evidence_step", cells.JOERN_CONFIRM)[0] == cells.OFF
    assert base.manifest_sha256 != no_g9.manifest_sha256 != no_joern.manifest_sha256


def test_a_part_of_a_tools_rules_can_be_a_source_of_its_own():
    """The wrapper query as a unit source: CodeQL's rules split into two declared sources."""
    cell = flow()
    components = cells.components_of(cell)
    codeql = next(s for s in components["detection_sources"] if s["tool"] == "codeql")
    wrapper = "st/cwe-78-py/wrapper-call-site"
    standard = [rule for rule in codeql["rules"] if rule != wrapper]
    components["detection_sources"] = [
        s for s in components["detection_sources"] if s["tool"] != "codeql"
    ] + [
        {**codeql, "id": "codeql-standard", "rules": standard, "rule_set": "standard"},
        {
            **codeql,
            "id": "codeql-wrapper",
            "rules": [wrapper],
            "rule_set": "wrapper",
            "enabled": False,
        },
    ]
    split = cells.cell_from_member(
        cell.member, "python", cell_id="x", family=cell.family, cwe=cell.cwe, components=components
    )
    assert [s.id for s in split.disabled_sources] == ["codeql-wrapper"]
    assert state(split, "detection_source", "codeql-wrapper") == (cells.OFF, cells.EXACT_INPUT)
    # The tool still runs: only the alerts of the source are removed, before the merge.
    assert split.effective_member is split.member
    assert state(split, "rule_family", cells.G1)[0] == cells.ON
    assert cells.source_of(split, "codeql", wrapper).id == "codeql-wrapper"  # type: ignore[union-attr]
    assert cells.source_of(split, "codeql", "py/command-line-injection").id == "codeql-standard"  # type: ignore[union-attr]
    assert cells.source_of(split, "semgrep", "tmp.run.subprocess-shell-true").id == "semgrep"  # type: ignore[union-attr]
    assert cells.source_of(split, "codeql", "py/unknown") is None
    assert cells.source_of(split, "eslint", "x") is None
    assert cells.canonical_rule("B607", ["B607"]) == "B607"
    for broken in (
        [{**codeql, "id": "a", "rules": standard}, {**codeql, "id": "b", "rules": []}],
        [{**codeql, "id": "a", "rules": standard}, {**codeql, "id": "b", "rules": standard}],
        [{**codeql, "id": "a", "rules": standard[:1]}, {**codeql, "id": "b", "rules": [wrapper]}],
    ):
        components["detection_sources"] = [
            s for s in components["detection_sources"] if s["tool"] != "codeql"
        ] + broken
        with pytest.raises(cells.CellError, match="sources of codeql"):
            cells.cell_from_member(
                cell.member, "python", cell_id="x", family="f", cwe="c", components=components
            )


def test_merge_scope_and_list_are_switches():
    cell = flow()
    merge_off = cells.reconfigure(cell, cell_id="m", merge=False)
    assert state(merge_off, "merge", "merge") == (cells.OFF, cells.POST_STEP)
    assert merge_off.effective_member is merge_off.member
    scope_off = cells.reconfigure(cell, cell_id="s", review_scope=False)
    assert state(scope_off, "review_scope", "review-scope-v1") == (cells.OFF, cells.EXACT_KEY)
    assert "review_scope" not in scope_off.effective_member.configs["python"]
    no_list = cells.reconfigure(cell, cell_id="l", list_policy=cells.NO_LIST)
    assert state(no_list, "list_policy", "none") == (cells.ON, cells.EXACT_KEY)
    assert "review_list" not in no_list.effective_member.configs["python"]
    unified = cells.reconfigure(cell, cell_id="u", list_policy=cells.UNIFIED_LIST)
    assert state(unified, "list_policy", cells.UNIFIED_LIST) == (cells.ON, cells.POST_STEP)
    assert "review_list" not in unified.effective_member.configs["python"]


def test_the_two_tools_condition_is_a_choice_of_split():
    javascript = cells.load_cell(ROOT, JS_FLOW)
    assert javascript.components.review_list == "evidence-list-v2"
    tiers = cells.reconfigure(javascript, cell_id="t", list_policy="split:evidence-list-v1")
    assert state(tiers, "list_policy", "evidence-list-v1") == (cells.ON, cells.EXACT_KEY)
    assert tiers.effective_member.configs["javascript"]["review_list"] == "evidence-list-v1"
    same = cells.reconfigure(javascript, cell_id="s", list_policy="split:evidence-list-v2")
    assert state(same, "list_policy", "evidence-list-v2") == (cells.ON, cells.NONE)
    with pytest.raises(cells.CellError, match="not defined for this member and language"):
        cells.reconfigure(javascript, cell_id="p", list_policy="split:evidence-list-py-v1")


def test_detection_members_switch_their_evidence_by_field():
    g6 = load_member_profile(ROOT, "profiles/path-traversal-js-v0.3/profile.json")
    assert isinstance(g6, DetectionProfile) and g6.evidence is not None
    cell = cells.cell_from_member(
        g6, "javascript", cell_id="g6", family="path-traversal", cwe="CWE-22"
    )
    assert cell.components.steps == (cells.MEMBER_EVIDENCE,)
    off = cells.reconfigure(cell, cell_id="x", off=[("rule_family", g6.evidence.rule)])
    assert state(off, "rule_family", g6.evidence.rule) == (cells.OFF, cells.EXACT_FIELD)
    assert off.effective_member.evidence is None  # type: ignore[union-attr]
    step = cells.reconfigure(cell, cell_id="y", off=[("evidence_step", cells.MEMBER_EVIDENCE)])
    assert step.effective_member.evidence is None  # type: ignore[union-attr]
    values = load_member_profile(ROOT, "profiles/sql-injection-v0.10/profile.json")
    listed = cells.cell_from_member(
        values, "python", cell_id="v", family="sql-injection", cwe="CWE-89"
    )
    assert listed.components.review_list == "bandit-base-list-v1"
    assert [r.id for r in listed.components.rules] == ["L1_SQL_VALUES_NOT_DATA"]
    unified = cells.reconfigure(listed, cell_id="u", list_policy=cells.UNIFIED_LIST)
    # The list of a detection member is not a config key: the member still runs its value step.
    assert unified.effective_member is unified.member
    none = cells.reconfigure(listed, cell_id="n", list_policy=cells.NO_LIST)
    assert state(none, "list_policy", "none") == (cells.ON, cells.POST_STEP)
    barriers = load_member_profile(ROOT, "profiles/path-traversal-v0.7/profile.json")
    crosscheck = load_member_profile(ROOT, "profiles/parser-differential-js-v0.1/profile.json")
    assert [r.id for r in cells.derive_components(barriers, "python").rules] == [cells.G1]
    assert [r.mechanism for r in cells.derive_components(crosscheck, "javascript").rules] == [
        cells.EXACT_FIELD
    ]


def test_a_safety_evidence_member_can_only_be_vetoed():
    member = load_member_profile(ROOT, "profiles/path-traversal-v0.2/profile.json")
    cell = cells.cell_from_member(
        member, "python", cell_id="p", family="path-traversal", cwe="CWE-22"
    )
    assert [s.rules for s in cell.sources] == [("st/cwe-22/none", "st/cwe-22/all")]
    off = cells.reconfigure(cell, cell_id="x", off=[("rule_family", cells.G1)])
    assert state(off, "rule_family", cells.G1) == (cells.OFF, cells.VETO)
    scope_error = "no review scope to switch off"
    with pytest.raises(cells.CellError, match=scope_error):
        cells.reconfigure(cell, cell_id="y", review_scope=False)


# ------------------------------------------------------------------------- refused manifests


def edited(tmp_path: Path, edit: Any, *, source: str = PY_FLOW) -> tuple[Path, str]:
    """A copy of a pinned cell in its own root, with its manifest edited."""
    manifest = json.loads((ROOT / source).read_text(encoding="utf-8"))
    for relative in manifest["files"]:
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, target)
    edit(manifest)
    target = tmp_path / "cell.json"
    target.write_text(json.dumps(manifest), encoding="utf-8")
    return tmp_path, "cell.json"


def load_edited(tmp_path: Path, edit: Any) -> cells.CellConfig:
    root, manifest = edited(tmp_path, edit)
    return cells.load_cell(root, manifest, member=flow().member)


def components(manifest: dict[str, Any]) -> dict[str, Any]:
    found: dict[str, Any] = manifest["components"]
    return found


def test_an_edited_copy_loads_with_the_member_handed_in(tmp_path):
    def edit(manifest: dict[str, Any]) -> None:
        components(manifest)["rule_families"][0]["enabled"] = False

    cell = load_edited(tmp_path, edit)
    assert cell.silenced_rules == {cells.G1}
    assert cell.manifest_sha256 != flow().manifest_sha256


REFUSED: dict[str, tuple[Any, str]] = {
    "kind": (lambda m: m.update(kind="composite"), "Not a cell manifest"),
    "member-id": (lambda m: m["member"].update(profile_id="other"), "is not profile"),
    "member-hash": (lambda m: m["member"].update(sha256="0" * 64), "differs from the cell's pin"),
    "language": (lambda m: m.update(language="ruby"), "does not configure"),
    "no-family": (lambda m: m.update(family=""), "names its family"),
    "specification": (lambda m: m.update(specification="other.md"), "does not pin"),
    "missing-key": (lambda m: m.pop("arm"), "Malformed cell manifest"),
    "extra-tool": (
        lambda m: components(m)["detection_sources"].append(
            {"id": "e", "tool": "eslint", "level": "B1", "rule_set": "x", "enabled": True}
        ),
        "does not run eslint",
    ),
    "level": (
        lambda m: components(m)["detection_sources"][0].update(level="B9"),
        "unknown level",
    ),
    "rule": (
        lambda m: components(m)["detection_sources"][0]["rules"].append("not-a-rule"),
        "names rules the member does not run",
    ),
    "pin": (
        lambda m: components(m)["detection_sources"][1]["pins"].update(
            {"tools/bandit/bandit.ini": "0" * 64}
        ),
        "pins tools/bandit/bandit.ini differently",
    ),
    "enabled": (
        lambda m: components(m)["detection_sources"][0].update(enabled="yes"),
        "true or false",
    ),
    "same-id": (
        lambda m: components(m)["detection_sources"][1].update(id="semgrep"),
        "share an id",
    ),
    "undeclared-tool": (
        lambda m: components(m)["detection_sources"].pop(),
        "which the cell does not declare",
    ),
    "all-off": (
        lambda m: [s.update(enabled=False) for s in components(m)["detection_sources"]],
        "detects nothing",
    ),
    "steps": (lambda m: components(m)["evidence_steps"].pop(), "Evidence steps differ"),
    "rules": (lambda m: components(m)["rule_families"].pop(), "Rule families differ"),
    "scope": (lambda m: components(m)["review_scope"].update(scope=None), "Review scope differs"),
    "list": (
        lambda m: components(m)["list_policy"].update(member_list=None),
        "member's list differs",
    ),
    "list-policy": (
        lambda m: components(m)["list_policy"].update(policy="ranked"),
        "Unknown list policy",
    ),
    "policy": (lambda m: components(m).update(safety_policy="other"), "Unknown safety policy"),
    "mode": (lambda m: components(m)["threat_model"].update(mode="open"), "Unknown threat-model"),
    "measured-with-policy": (
        lambda m: components(m).update(safety_policy="shared-safety-v1"),
        "as-measured mode has no safety policy",
    ),
    "mode-without-policy": (
        lambda m: components(m)["threat_model"].update(mode="cautious"),
        "needs a safety policy",
    ),
    "cautious-with-assumptions": (
        lambda m: components(m).update(
            safety_policy="shared-safety-v1",
            threat_model={"mode": "cautious", "assumptions": [{"id": "a", "basis": "b"}]},
        ),
        "declares no assumption",
    ),
    "trusted-without-assumptions": (
        lambda m: components(m).update(
            safety_policy="shared-safety-v1", threat_model={"mode": "trusted-environment"}
        ),
        "must declare its assumptions",
    ),
    "trusted-without-basis": (
        lambda m: components(m).update(
            safety_policy="shared-safety-v1",
            threat_model={
                "mode": "trusted-environment",
                "assumptions": [{"id": "a", "basis": " "}],
            },
        ),
        "an id and a stated basis",
    ),
    "trusted-twice": (
        lambda m: components(m).update(
            safety_policy="shared-safety-v1",
            threat_model={
                "mode": "trusted-environment",
                "assumptions": [{"id": "a", "basis": "b"}, {"id": "a", "basis": "c"}],
            },
        ),
        "declared twice",
    ),
}


@pytest.mark.parametrize("name", sorted(REFUSED))
def test_a_manifest_that_misdescribes_its_member_is_refused(tmp_path, name):
    edit, message = REFUSED[name]
    with pytest.raises(cells.CellError, match=message):
        load_edited(tmp_path, edit)


def test_pinned_files_and_paths_are_checked(tmp_path):
    root, manifest = edited(tmp_path, lambda m: None)
    (root / "profiles" / "cells" / "CELLS.md").write_text("changed", encoding="utf-8")
    with pytest.raises(cells.CellError, match="Cell hash mismatch"):
        cells.load_cell(root, manifest, member=flow().member)
    with pytest.raises(cells.CellError, match="escapes its root"):
        cells.load_cell(root, "../cell.json")
    with pytest.raises(cells.CellError, match="unreadable"):
        cells.load_cell(root, "missing.json")
    (root / "list.json").write_text("[]", encoding="utf-8")
    with pytest.raises(cells.CellError, match="JSON object"):
        cells.load_cell(root, "list.json")


def test_reconfigure_and_unpinned_cells_are_checked_like_manifests():
    cell = flow()
    with pytest.raises(cells.CellError, match="an ID of its own"):
        cells.reconfigure(cell, cell_id=cell.cell_id)
    with pytest.raises(cells.CellError, match="Unknown component kind"):
        cells.reconfigure(cell, cell_id="x", off=[("tool", "bandit")])
    with pytest.raises(cells.CellError, match="has no rule_family"):
        cells.reconfigure(cell, cell_id="x", off=[("rule_family", cells.G9)])
    with pytest.raises(cells.CellError, match="does not configure"):
        cells.cell_from_member(cell.member, "javascript", cell_id="x", family="f", cwe="c")
    with pytest.raises(cells.CellError, match="Malformed cell components"):
        cells.cell_from_member(
            cell.member, "python", cell_id="x", family="f", cwe="c", components={"merge": {}}
        )
    cautious = cells.reconfigure(
        cell,
        cell_id="c",
        arm="A3",
        threat_model={"mode": "cautious"},
        safety_policy="shared-safety-v1",
    )
    assert (cautious.arm, cautious.threat_model.mode) == ("A3", "cautious")
    assert cautious.state_of("rule_family", cells.G8) == cells.ON
    with pytest.raises(KeyError):
        cautious.state_of("rule_family", cells.G9)


def add_second_python_cell(manifest: dict[str, Any]) -> None:
    manifest["cells"].append({"cell_id": "cell-cwe78-python-a2-flow-v0.1", "cell": PY_FLOW})
    manifest["files"][PY_FLOW] = hashlib.sha256((ROOT / PY_FLOW).read_bytes()).hexdigest()


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        (lambda m: m.update(kind="cell"), "Not a cell composite"),
        (lambda m: m.update(cells=[]), "at least one cell"),
        (lambda m: m["cells"][0].update(cell="profiles/cells/other/cell.json"), "does not pin"),
        (lambda m: m["cells"][0].update(cell_id="other"), "is not other"),
        (lambda m: m.update(specification="other.md"), "does not pin other.md"),
        (lambda m: m.pop("profile_id"), "Malformed cell composite"),
        (add_second_python_cell, "Two cells for command-injection on python"),
    ],
)
def test_a_malformed_cell_composite_is_refused(tmp_path, monkeypatch, edit, message):
    manifest = json.loads(
        (ROOT / "profiles/cells/cells-a2-v0.1/cells.json").read_text(encoding="utf-8")
    )
    edit(manifest)
    # A root of its own holding the files the composite pins; the cells themselves are loaded
    # from the repository, where their members live.
    for relative in manifest.get("files", {}):
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, target)
    (tmp_path / "cells.json").write_text(json.dumps(manifest), encoding="utf-8")
    load = cells.load_cell
    monkeypatch.setattr(cells, "load_cell", lambda root, path: load(ROOT, path))
    with pytest.raises(cells.CellError, match=message):
        cells.load_cell_composite(tmp_path, "cells.json")
