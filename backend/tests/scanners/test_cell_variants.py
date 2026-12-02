"""Configuration variants of a cell (`app.scanners.cell_variants`): each is a change of
switches, and each test says what the variant changes and what it leaves alone.

The variants are prepared for comparison; none is a chosen configuration.
"""

import copy
from pathlib import Path
from typing import Any

import pytest

from app.scanners import cell_variants as cv
from app.scanners import cells
from app.scanners.profile import load_member_profile

ROOT = Path(__file__).resolve().parents[3]
PY_BASE = "cell-cwe78-python-a2-base-v0.1"
PY_FLOW = "cell-cwe78-python-a2-flow-v0.1"
PY_DEEP = "cell-cwe78-python-a2-deep-v0.1"
JS_BASE = "cell-cwe78-javascript-a2-base-v0.1"
JS_FLOW = "cell-cwe78-javascript-a2-flow-v0.1"


def base(cell_id: str) -> cells.CellConfig:
    return cells.load_cell(ROOT, f"profiles/cells/{cell_id}/cell.json")


def config(cell: cells.CellConfig) -> dict[str, Any]:
    return copy.deepcopy(dict(cell.effective_member.configs[cell.language]))


def states(cell: cells.CellConfig, component: str) -> dict[str, str]:
    return {s.id: s.state for s in cell.switches if s.component == component}


def member_cell(profile_id: str, language: str, family: str, cwe: str) -> cells.CellConfig:
    member = load_member_profile(ROOT, f"profiles/{profile_id}/profile.json")
    return cells.cell_from_member(member, language, cell_id=profile_id, family=family, cwe=cwe)


def test_every_row_of_the_catalogue_builds_or_says_what_it_waits_for():
    rows = cv.table()
    assert {row["status"] for row in rows} == {cv.READY, cv.UNPROVEN_SCOPE, cv.WAITING}
    for row in rows:
        # The covering test exists in this file.
        module, _, name = row["covered_by"].partition("::")
        assert module == "tests/scanners/test_cell_variants.py" and name in globals(), row
        cell = base(row["cell"])
        if row["variant"] == "confirmation-codeql":
            assert row["status"] == cv.WAITING and "agent B" in row["waiting_on"]
            with pytest.raises(cells.CellError, match="waits for that evidence step"):
                cv.build(cell, row["variant"])
            continue
        built = cv.build(cell, row["variant"])
        assert built.cell_id == f"{row['cell']}+{row['variant']}" != cell.cell_id
        assert built.member is cell.member and built.manifest_sha256 != cell.manifest_sha256
        # No variant brings in a rule that is kept outside the main scan configurations.
        assert cv.outside_main(built) == ()
        assert (row["waiting_on"] is not None) == (row["status"] == cv.WAITING)
    with pytest.raises(cells.CellError, match="not defined for cell"):
        cv.build(base(JS_BASE), "no-joern-g9")
    with pytest.raises(cells.CellError, match="Unknown variant"):
        cv.build(base(JS_BASE), "no-such-variant")


def test_without_joern_and_g9_the_deep_member_decides_as_the_standard_one():
    deep = base(PY_DEEP)
    assert deep.a2_equivalent and deep.member.profile_id == "command-injection-v0.12"
    assert cells.JOERN_CONFIRM in deep.components.steps
    trial = cv.build(deep, "no-joern-g9")
    assert states(trial, "evidence_step")[cells.JOERN_CONFIRM] == cells.OFF
    assert states(trial, "rule_family")[cells.G9] == cells.OFF
    others = {k: v for k, v in states(trial, "rule_family").items() if k != cells.G9}
    assert set(others.values()) == {cells.ON}
    # What is left is the standard member's Python configuration, key for key.
    standard = load_member_profile(ROOT, "profiles/command-injection-v0.11/profile.json")
    effective, expected = config(trial), copy.deepcopy(dict(standard.configs["python"]))
    assert effective.pop("config_id") != expected.pop("config_id")
    assert effective == expected
    # Nothing of the deep member is deleted or edited.
    assert "constant_origin" in deep.member.configs["python"]["adjudication"]


def test_the_confirmation_source_is_a_switch_with_three_values():
    deep = base(PY_DEEP)
    assert cv.CONFIRMATION_SOURCES == ("none", "joern", "codeql")
    joern = cv.with_confirmation_source(deep, cv.JOERN, cell_id="j")
    assert joern.a2_equivalent and joern.effective_member is deep.member
    none = cv.with_confirmation_source(deep, cv.NO_CONFIRMATION, cell_id="n")
    assert states(none, "evidence_step")[cells.JOERN_CONFIRM] == cells.OFF
    # The rule stays declared, loses its confirmation and can no longer filter.
    assert states(none, "rule_family")[cells.G9] == cells.FAIL_CLOSED
    assert cells.G9 in none.silenced_rules
    assert "constant_origin" not in config(none)["adjudication"]
    with pytest.raises(cells.CellError, match="CodeQL"):
        cv.with_confirmation_source(deep, cv.CODEQL, cell_id="c")
    with pytest.raises(cells.CellError, match="Unknown confirmation source"):
        cv.with_confirmation_source(deep, "semgrep", cell_id="s")
    with pytest.raises(cells.CellError, match="no constant-origin proof"):
        cv.with_confirmation_source(base(PY_FLOW), cv.NO_CONFIRMATION, cell_id="f")


@pytest.mark.parametrize("cell_id", [JS_BASE, JS_FLOW])
def test_without_g4_only_the_semgrep_evidence_keys_leave_the_config(cell_id):
    cell = base(cell_id)
    variant = cv.build(cell, "no-g4")
    assert states(variant, "rule_family")[cells.G4] == cells.OFF
    assert states(variant, "evidence_step")[cells.SEMGREP_EVIDENCE] == cells.OFF
    # Nothing else is switched: every other rule, step, source, the merge, the scope, the list.
    for component in ("rule_family", "evidence_step", "detection_source", "merge", "list_policy"):
        before, after = states(cell, component), states(variant, component)
        changed = {key for key in before if before[key] != after[key]}
        assert changed <= {cells.G4, cells.SEMGREP_EVIDENCE}, component
    expected = copy.deepcopy(dict(cell.member.configs[cell.language]))
    assert expected["adjudication"].pop("semgrep_evidence")
    assert config(variant) == expected
    assert variant.list_policy == cell.list_policy and variant.merge == cell.merge
    assert [s.id for s in variant.sources if s.enabled] == [s.id for s in cell.sources]


def test_the_wrapper_query_is_a_source_that_can_be_switched():
    flow = base(PY_FLOW)
    on = cv.build(flow, "wrapper-on")
    # Declared as a source of its own and left on: the member as it is.
    assert on.a2_equivalent and on.effective_member is flow.member
    wrapper = next(s for s in on.sources if s.id == cv.WRAPPER_SOURCE)
    assert (wrapper.tool, wrapper.rules, wrapper.enabled) == ("codeql", (cv.WRAPPER_RULE,), True)
    off = cv.build(flow, "wrapper-off")
    assert [(s.id, s.rules) for s in off.disabled_sources] == [
        (cv.WRAPPER_SOURCE, (cv.WRAPPER_RULE,))
    ]
    assert states(off, "detection_source")[cv.WRAPPER_SOURCE] == cells.OFF
    # CodeQL still runs with its other rules; no rule family or step changes.
    assert states(off, "detection_source")["codeql"] == cells.ON
    assert states(off, "rule_family") == states(flow, "rule_family")
    assert states(off, "evidence_step") == states(flow, "evidence_step")
    assert off.effective_member is flow.member  # an input filter, not a change of the config
    assert {row["status"] for row in cv.table() if row["variant"].startswith("wrapper-")} == {
        cv.WAITING
    }
    with pytest.raises(cells.CellError, match="does not run the wrapper"):
        cv.with_wrapper_query(base(PY_BASE), False, cell_id="x")


def test_g1_and_g3_off_is_proven_for_one_member_only():
    entry = cv.variant("no-g1-g3")
    assert entry.cells == {
        PY_FLOW: cv.READY,
        PY_BASE: cv.UNPROVEN_SCOPE,
        PY_DEEP: cv.UNPROVEN_SCOPE,
    }
    for cell_id in entry.cells:
        cell = base(cell_id)
        variant = cv.build(cell, "no-g1-g3")
        rules = states(variant, "rule_family")
        assert (rules[cells.G1], rules[cells.G3]) == (cells.OFF, cells.OFF)
        assert rules[cells.G2] == rules[cells.G8] == cells.ON
        assert states(variant, "evidence_step")[cells.CODEQL_EVIDENCE] == cells.OFF
        # Rule G8's argv rules stay in the Semgrep evidence step, which still runs.
        assert states(variant, "evidence_step")[cells.SEMGREP_EVIDENCE] == cells.ON
        evidence = config(variant)["adjudication"]
        assert "codeql_evidence" not in evidence
        assert "argv_element_rule" in evidence["semgrep_evidence"]
        assert "baseline_rule" not in evidence["semgrep_evidence"]


@pytest.mark.parametrize(
    "cell_id", [PY_BASE, PY_FLOW, JS_FLOW, "cell-cwe89-python-a2-standard-v0.1"]
)
def test_the_three_list_variants_change_the_list_and_nothing_else(cell_id):
    cell = base(cell_id)
    assert cells.LIST_VARIANTS == {
        "L0": "unified-list-v0",
        "L1": "unified-rank-v2",
        "L2": cells.MEMBER_LIST,
    }
    present = cv.build(cell, "list-L2")
    assert present.a2_equivalent and present.effective_member is cell.member
    for name in ("L0", "L1"):
        variant = cv.build(cell, f"list-{name}")
        assert variant.list_policy == cells.LIST_VARIANTS[name]
        (switch,) = [s for s in variant.switches if s.mechanism != cells.NONE]
        assert (switch.component, switch.mechanism) == ("list_policy", cells.POST_STEP)
        expected = copy.deepcopy(dict(cell.member.configs[cell.language]))
        # A priority member's own split is a config key; the unified list replaces it.
        expected.pop("review_list", None)
        assert config(variant) == expected
    with pytest.raises(cells.CellError, match="Unknown list variant"):
        cv.with_list_variant(cell, "L3", cell_id="x")


def test_rules_kept_outside_the_main_configurations_are_named():
    for cell_id in (PY_BASE, PY_FLOW, PY_DEEP, JS_BASE, JS_FLOW):
        assert cv.outside_main(base(cell_id)) == ()
    g10 = member_cell("sql-injection-v0.9", "python", "sql-injection", "CWE-89")
    assert cv.outside_main(g10) == ("G10_SQL_TEXT_NOT_DATA",)
    g5 = member_cell("command-injection-v0.4", "javascript", "command-injection", "CWE-78")
    assert cells.G5 in cv.outside_main(g5)
    barrier = member_cell("path-traversal-v0.7", "python", "path-traversal", "CWE-22")
    assert len(cv.outside_main(barrier)) == 1
    # Switched off, the rule no longer counts.
    off = cells.reconfigure(g5, cell_id="g5-off", off=[("rule_family", cells.G5)])
    assert cells.G5 not in cv.outside_main(off)


def test_a_composite_refuses_a_cell_that_takes_a_tool_from_another_cell_of_its_language():
    """A language's scanners run once: a tool switched off in one cell would be missing for
    every other cell of the language that reads it."""
    composite = cells.load_cell_composite(ROOT, "profiles/cells/cells-a2-v0.1/cells.json")
    assert composite.composite_profile().members  # the pinned composite assembles
    python = [cell for cell in composite.cells if cell.language == "python"]
    assert len(python) == 2
    first = next(cell for cell in python if cell.family == "command-injection")
    without = cells.reconfigure(first, cell_id="no-codeql", off=[("detection_source", "codeql")])
    assert without.off_tools == {"codeql"}
    changed = tuple(without if cell is first else cell for cell in composite.cells)
    broken = cells.CellComposite(
        profile_id="x",
        manifest_sha256="",
        root=ROOT,
        cells=changed,
        specification_sha256="",
    )
    with pytest.raises(cells.CellError, match="switches codeql off while"):
        broken.composite_profile()
    # A part of a tool's rules switched off removes alerts only: the tool still runs for all.
    partly = cv.build(base(PY_FLOW), "wrapper-off")
    assert partly.off_tools == frozenset()
