"""Configuration variants of a cell: each a change of switches, never a change of code.

The owner's decisions of 2026-12-01 ask for variants to be PREPARED for comparison; none of them
is a chosen configuration, none changes a default, and nothing a variant switches off is
deleted. A variant is built from a base cell by `build`: a new, unpinned cell with an ID of its
own (`cells.reconfigure`), checked like a manifest. `CATALOGUE` says, for each variant, which
base cells it applies to and how far it is proven:

- `ready`: the configuration loads and a test covers what it changes and what it leaves alone;
- `unproven-scope`: the configuration loads, but no replay proves on stored outputs that what
  it switches off decides nothing for that member, so it must not be read as "no effect";
- `waiting`: something another role owns is missing (named in `waiting_on`).

A minimal configuration is a development baseline. Fewer components, less time or less to read
is never a reduction of false alerts and is never reported as one.

Stdlib and scanner modules only.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from app.scanners.cells import (
    G1,
    G3,
    G4,
    G5,
    G9,
    JOERN_CONFIRM,
    LIST_VARIANTS,
    SEMGREP_EVIDENCE,
    CellConfig,
    CellError,
    cell_from_member,
    components_of,
    reconfigure,
)

READY: Final = "ready"
UNPROVEN_SCOPE: Final = "unproven-scope"
WAITING: Final = "waiting"

# The second source that confirms a constant-origin proof (rule G9).
NO_CONFIRMATION: Final = "none"
JOERN: Final = "joern"
CODEQL: Final = "codeql"
CONFIRMATION_SOURCES: Final = (NO_CONFIRMATION, JOERN, CODEQL)

WRAPPER_RULE: Final = "st/cwe-78-py/wrapper-call-site"
WRAPPER_SOURCE: Final = "codeql-wrapper-call-sites"

# Rule families kept OUTSIDE the main scan configurations (owner's decision, 2026-12-01): they
# filtered nothing on stored real code, or were judged not safe as built. Rule G7 and the path
# barrier step are fields of a detection member (`crosscheck`, `barriers`), named by their rule.
G10: Final = "G10_SQL_TEXT_NOT_DATA"
_OUTSIDE_MAIN_RULES: Final = frozenset({G5, G10})
_OUTSIDE_MAIN_FIELDS: Final = frozenset({"crosscheck", "barriers"})


def outside_main(cell: CellConfig) -> tuple[str, ...]:
    """The enabled rule families of `cell` that are kept outside the main scan configurations.

    Empty for a cell that may serve as a main scan configuration; a cell that lists any is an
    experimental configuration and must be called one.
    """
    enabled = {rule.id for rule in cell.rule_families if rule.enabled}
    found = [
        spec.id
        for spec in cell.components.rules
        if spec.id in enabled
        and (spec.id in _OUTSIDE_MAIN_RULES or _OUTSIDE_MAIN_FIELDS & set(spec.keys))
    ]
    return tuple(found)


def without_joern_and_g9(cell: CellConfig, *, cell_id: str) -> CellConfig:
    """The trial configuration without Joern and rule G9."""
    return reconfigure(
        cell,
        cell_id=cell_id,
        off=[("evidence_step", JOERN_CONFIRM), ("rule_family", G9)],
    )


def with_confirmation_source(cell: CellConfig, source: str, *, cell_id: str) -> CellConfig:
    """`cell` with the given second source for the constant-origin proof.

    `joern`: the member as it is. `none`: the Joern step is off, so rule G9 stays declared and
    fails closed: its own proof is still computed and recorded, and it filters nothing. `codeql`:
    a constant-origin proof confirmed by CodeQL; no member of this checkout has such a step, so
    the value is refused until one is integrated.
    """
    if source not in CONFIRMATION_SOURCES:
        raise CellError(f"Unknown confirmation source: {source!r}")
    if JOERN_CONFIRM not in cell.components.steps:
        raise CellError(f"Cell {cell.cell_id} has no constant-origin proof to confirm")
    if source == CODEQL:
        raise CellError(
            "No member of this checkout confirms a constant-origin proof with CodeQL: the "
            "variant waits for that evidence step"
        )
    if source == JOERN:
        return reconfigure(cell, cell_id=cell_id)
    return reconfigure(cell, cell_id=cell_id, off=[("evidence_step", JOERN_CONFIRM)])


def without_g4(cell: CellConfig, *, cell_id: str) -> CellConfig:
    """Rule G4 and the `semgrep-evidence` step that serves it, off as one unit."""
    return reconfigure(
        cell,
        cell_id=cell_id,
        off=[("rule_family", G4), ("evidence_step", SEMGREP_EVIDENCE)],
    )


def without_g1_g3(cell: CellConfig, *, cell_id: str) -> CellConfig:
    """Rules G1 and G3 off, and with G1 the `codeql-evidence` step only it reads (variant C1)."""
    return reconfigure(cell, cell_id=cell_id, off=[("rule_family", G1), ("rule_family", G3)])


def with_wrapper_query(cell: CellConfig, enabled: bool, *, cell_id: str) -> CellConfig:
    """The wrapper call-site query as a detection source of its own, on or off.

    CodeQL's rules are split into two declared sources; off removes the wrapper query's alerts
    before the merge (an exact input filter). Whether a call site of a wrapper is a flaw SITE of
    its own is a rule of the evaluation's alert-to-unit mapping, which this module does not set.
    """
    components = components_of(cell)
    sources: list[dict[str, Any]] = components["detection_sources"]
    codeql = next(
        (s for s in sources if s["tool"] == "codeql" and WRAPPER_RULE in s["rules"]), None
    )
    if codeql is None:
        raise CellError(f"Cell {cell.cell_id} does not run the wrapper call-site query")
    others = [rule for rule in codeql["rules"] if rule != WRAPPER_RULE]
    split = [
        {**codeql, "rules": others},
        {
            **codeql,
            "id": WRAPPER_SOURCE,
            "rule_set": "st-wrapper-call-site",
            "rules": [WRAPPER_RULE],
            "pins": {},
            "enabled": enabled,
        },
    ]
    components["detection_sources"] = [
        entry for source in sources for entry in (split if source is codeql else [source])
    ]
    return cell_from_member(
        cell.member,
        cell.language,
        cell_id=cell_id,
        family=cell.family,
        cwe=cell.cwe,
        arm=cell.arm,
        components=components,
    )


def with_list_variant(cell: CellConfig, variant: str, *, cell_id: str) -> CellConfig:
    """`cell` with list variant L0, L1 or L2 (`cells.LIST_VARIANTS`)."""
    if variant not in LIST_VARIANTS:
        raise CellError(f"Unknown list variant: {variant!r}")
    return reconfigure(cell, cell_id=cell_id, list_policy=LIST_VARIANTS[variant])


@dataclass(frozen=True, slots=True)
class Variant:
    variant_id: str
    switched: str
    # Base cell ID -> status there.
    cells: Mapping[str, str]
    covered_by: str
    waiting_on: str | None = None
    note: str = ""


_PY_BASE: Final = "cell-cwe78-python-a2-base-v0.1"
_PY_FLOW: Final = "cell-cwe78-python-a2-flow-v0.1"
_PY_DEEP: Final = "cell-cwe78-python-a2-deep-v0.1"
_JS_BASE: Final = "cell-cwe78-javascript-a2-base-v0.1"
_JS_FLOW: Final = "cell-cwe78-javascript-a2-flow-v0.1"
_SQL_STANDARD: Final = "cell-cwe89-python-a2-standard-v0.1"
_SQL_DEEP: Final = "cell-cwe89-python-a2-deep-v0.1"
_ALL: Final = (_PY_BASE, _PY_FLOW, _PY_DEEP, _JS_BASE, _JS_FLOW, _SQL_STANDARD, _SQL_DEEP)
_TESTS: Final = "tests/scanners/test_cell_variants.py"

CATALOGUE: Final[tuple[Variant, ...]] = (
    Variant(
        "no-joern-g9",
        "evidence step joern-confirm off, rule G9 off",
        {_PY_DEEP: READY},
        f"{_TESTS}::test_without_joern_and_g9_the_deep_member_decides_as_the_standard_one",
        note="the only cell with Joern and G9 is the Python part of the deep member",
    ),
    Variant(
        "confirmation-none",
        "confirmation source of the constant-origin proof: none (G9 fails closed)",
        {_PY_DEEP: READY},
        f"{_TESTS}::test_the_confirmation_source_is_a_switch_with_three_values",
    ),
    Variant(
        "confirmation-joern",
        "confirmation source of the constant-origin proof: Joern (the member as it is)",
        {_PY_DEEP: READY},
        f"{_TESTS}::test_the_confirmation_source_is_a_switch_with_three_values",
        note="a stored run of a member that asks Joern cannot be replayed without Joern",
    ),
    Variant(
        "confirmation-codeql",
        "confirmation source of the constant-origin proof: CodeQL",
        {_PY_DEEP: WAITING},
        f"{_TESTS}::test_the_confirmation_source_is_a_switch_with_three_values",
        waiting_on="agent B: a constant-origin proof computed by CodeQL as an evidence step",
    ),
    Variant(
        "no-g4",
        "rule G4 off with the JavaScript-only semgrep-evidence step",
        {_JS_BASE: READY, _JS_FLOW: READY},
        f"{_TESTS}::test_without_g4_only_the_semgrep_evidence_keys_leave_the_config",
    ),
    Variant(
        "wrapper-on",
        "the wrapper call-site query as a detection source of its own, on",
        {_PY_FLOW: WAITING},
        f"{_TESTS}::test_the_wrapper_query_is_a_source_that_can_be_switched",
        waiting_on="agent G: the alert-to-unit mapping rule for call sites of a wrapper",
        note="not approved for switching off; sites and cases are reported apart",
    ),
    Variant(
        "wrapper-off",
        "the wrapper call-site query's alerts removed before the merge",
        {_PY_FLOW: WAITING},
        f"{_TESTS}::test_the_wrapper_query_is_a_source_that_can_be_switched",
        waiting_on="agent G: the alert-to-unit mapping rule for call sites of a wrapper",
        note="not approved for switching off; sites and cases are reported apart",
    ),
    Variant(
        "no-g1-g3",
        "rules G1 and G3 off, with the codeql-evidence step only G1 reads",
        {_PY_FLOW: READY, _PY_BASE: UNPROVEN_SCOPE, _PY_DEEP: UNPROVEN_SCOPE},
        f"{_TESTS}::test_g1_and_g3_off_is_proven_for_one_member_only",
        note="proven scope: member command-injection-py-v0.3 on E9, NVD-11 and HO2 (candidate C1)",
    ),
    Variant(
        "list-L0",
        "one list without ranking (unified-list-v0); the number of tools is not used",
        dict.fromkeys(_ALL, READY),
        f"{_TESTS}::test_the_three_list_variants_change_the_list_and_nothing_else",
    ),
    Variant(
        "list-L1",
        "one list ranked by mechanism and independent pieces of evidence (unified-rank-v2)",
        dict.fromkeys(_ALL, READY),
        f"{_TESTS}::test_the_three_list_variants_change_the_list_and_nothing_else",
        note="the SQL rank reason sql_text_not_executed is read when an evidence step records it",
    ),
    Variant(
        "list-L2",
        "the member's own lists (the present review/reference split, or none)",
        dict.fromkeys(_ALL, READY),
        f"{_TESTS}::test_the_three_list_variants_change_the_list_and_nothing_else",
    ),
)

_BUILDERS: Final = {
    "no-joern-g9": without_joern_and_g9,
    "no-g4": without_g4,
    "no-g1-g3": without_g1_g3,
}


def variant(variant_id: str) -> Variant:
    for entry in CATALOGUE:
        if entry.variant_id == variant_id:
            return entry
    raise CellError(f"Unknown variant: {variant_id!r}")


def build(cell: CellConfig, variant_id: str, *, cell_id: str | None = None) -> CellConfig:
    """The cell of `variant_id` made from the base cell `cell`."""
    entry = variant(variant_id)
    if cell.cell_id not in entry.cells:
        raise CellError(f"Variant {variant_id} is not defined for cell {cell.cell_id}")
    new_id = cell_id or f"{cell.cell_id}+{variant_id}"
    if variant_id.startswith("confirmation-"):
        return with_confirmation_source(
            cell, variant_id.removeprefix("confirmation-"), cell_id=new_id
        )
    if variant_id.startswith("wrapper-"):
        return with_wrapper_query(cell, variant_id == "wrapper-on", cell_id=new_id)
    if variant_id.startswith("list-"):
        return with_list_variant(cell, variant_id.removeprefix("list-"), cell_id=new_id)
    return _BUILDERS[variant_id](cell, cell_id=new_id)


def table(base_cells: Sequence[str] = _ALL) -> list[dict[str, Any]]:
    """The catalogue as rows: variant, cell, what is switched, covering test, status."""
    return [
        {
            "variant": entry.variant_id,
            "cell": cell_id,
            "switched": entry.switched,
            "covered_by": entry.covered_by,
            "status": status,
            "waiting_on": entry.waiting_on if status == WAITING else None,
            "note": entry.note,
        }
        for entry in CATALOGUE
        for cell_id, status in entry.cells.items()
        if cell_id in base_cells
    ]
