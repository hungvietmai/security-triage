"""Cell configuration: one analysis family on one language, declared, switched and hashed.

A cell manifest (`profiles/cells/<cell-id>/cell.json`, `"kind": "cell"`) is a NEW, opt-in layer
beside the existing profiles. It pins one existing member profile (loaded and hash-checked by
`app.scanners.profile`, which is not changed) and declares, for that member and one language:

- the detection sources (tool, rule-set level B1/B2/B3, the rules and the pins they stand for);
- the evidence steps and the adjudication rule families;
- the merge step, the review scope, the list policy, the threat-model mode and the safety policy.

Every component has a switch. The loader derives the member's real components from the member's
own config (`derive_components`) and refuses a manifest that declares something the member does
not have, or a pin that differs: a cell cannot describe a pipeline that does not run. A switch
turned off becomes an *effective member* (`CellConfig.effective_member`): a copy of the loaded
member whose config has lost exactly the keys the pinned code reads for that component. The pinned
code then decides by itself, so such an ablation is exact. A rule family without a key of its own
is switched off by a veto after the member ran (`mechanism: "veto"`), which is only an upper bound
and is labelled as such. A component that is on while something it needs is off is `fail_closed`:
it can no longer filter.

With every switch at the member's own value (`a2_equivalent`), the effective member IS the loaded
member object and the cell layer changes nothing: the cell reproduces the member profile exactly.

Stdlib and scanner modules only (tests/test_architecture.py). Rule names are those of
app/triage/adjudicate.py; tests/scanners/test_cells.py keeps the two in step.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from app.scanners.profile import (
    PRIMARY_PER_LANGUAGE,
    REVIEW_LIST_LANGUAGE_OF,
    AnyProfile,
    CompositeProfile,
    DetectionProfile,
    ProfileError,
    ScanProfile,
    check_language_primaries,
    check_member_scopes,
    language_view,
    load_member_profile,
)


class CellError(ProfileError):
    """The cell manifest is malformed, disagrees with its member, or combines switches illegally."""


CELL_KIND: Final = "cell"
CELL_COMPOSITE_KIND: Final = "cell-composite"
CELL_SCHEMA: Final = 1

# Comparator levels a detection source may declare. B1: the tool as configured inside the
# pipeline; B2: the tool with its official fitting security rule set; B3: the extended audit set.
LEVELS: Final = ("B1", "B2", "B3")

ON: Final = "on"
OFF: Final = "off"
FAIL_CLOSED: Final = "fail_closed"

# How a switch takes effect; reported with every ablation (OUTPUT-SCHEMA.md, section 2).
NONE: Final = "none"
EXACT_KEY: Final = "exact-config-key"
EXACT_INPUT: Final = "exact-input-filter"
EXACT_FIELD: Final = "exact-profile-field"
VETO: Final = "veto"
POST_STEP: Final = "post-step"

# Threat-model modes. "as-measured" is what the member did when it was measured: no cell policy.
AS_MEASURED: Final = "as-measured"
CAUTIOUS: Final = "cautious"
TRUSTED_ENVIRONMENT: Final = "trusted-environment"
THREAT_MODES: Final = (AS_MEASURED, CAUTIOUS, TRUSTED_ENVIRONMENT)
# How a policy cell reads an assumption that is not about the runtime (a model the rule
# declares, a limit of its evidence): "blocking" (the default: the unit is conditionally
# safe) or "recorded" (one of the rule's own conditions, kept with the decision).
BLOCKING: Final = "blocking"
RECORDED: Final = "recorded"
ANALYSIS_ASSUMPTIONS: Final = (BLOCKING, RECORDED)
# The safety policies a cell may name (app/triage/safety_policy.py names the same one).
SAFETY_POLICIES: Final = frozenset({"shared-safety-v1"})

# List policies. "member": whatever the member's own config names (a split, or no list);
# "none": no list entry at all; "unified-rank-v1": one ranked list (app/triage/unified_list.py).
MEMBER_LIST: Final = "member"
NO_LIST: Final = "none"
UNIFIED_LIST: Final = "unified-rank-v1"
# List variants of the owner's decision of 2026-12-01: L0, one list without any ranking
# (the number of tools is not used); L1, one list ranked by the mechanism and the
# independent pieces of the evidence; L2, the member's own two lists (MEMBER_LIST).
UNIFIED_PLAIN: Final = "unified-list-v0"
UNIFIED_MECHANISM: Final = "unified-rank-v2"
UNIFIED_POLICIES: Final = (UNIFIED_PLAIN, UNIFIED_LIST, UNIFIED_MECHANISM)
LIST_POLICIES: Final = (MEMBER_LIST, NO_LIST, *UNIFIED_POLICIES)
LIST_VARIANTS: Final = {"L0": UNIFIED_PLAIN, "L1": UNIFIED_MECHANISM, "L2": MEMBER_LIST}
# "split:<list>": another registered review/reference split of the same language in place of the
# member's own (profile.REVIEW_LISTS), for example the tier split without the two-tools condition.
SPLIT_PREFIX: Final = "split:"

# Rule families (app.triage.adjudicate, path_evidence, sql_text_evidence, parser_differential,
# path_barrier_units, sql_value_lists).
G1: Final = "G1_CODEQL_SAFETY_EVIDENCE"
G2: Final = "G2_LITERAL_COMMAND"
G3: Final = "G3_SEMGREP_DEAD_BRANCH"
G4: Final = "G4_JS_CONSTANT_COMMAND"
G5: Final = "G5_JS_CONSTANT_OR_NUMERIC_COMMAND"
G8: Final = "G8_CONSTANT_ARGV"
G9: Final = "G9_CONSTANT_ORIGIN"
SEMGREP_EVIDENCE: Final = "semgrep-evidence"
CODEQL_EVIDENCE: Final = "codeql-evidence"
JOERN_CONFIRM: Final = "joern-confirm"
MEMBER_EVIDENCE: Final = "member-evidence"
# The detection source an evidence step cannot run without (app.scanners.pipeline: the evidence
# queries need the CodeQL database; Semgrep's evidence rules run only after its detection step).
STEP_NEEDS_SOURCE: Final[Mapping[str, str | None]] = {
    SEMGREP_EVIDENCE: "semgrep",
    CODEQL_EVIDENCE: "codeql",
    JOERN_CONFIRM: None,
    MEMBER_EVIDENCE: "codeql",
}


@dataclass(frozen=True, slots=True)
class Source:
    """A detection source: a tool with the rule set the member runs, at a declared level."""

    id: str
    tool: str
    level: str
    rule_set: str
    # Canonical rule IDs of the set; empty means every rule of the tool.
    rules: tuple[str, ...]
    # What pins the set: path -> SHA-256 (rule files, tool configs, queries).
    pins: Mapping[str, str]
    enabled: bool


@dataclass(frozen=True, slots=True)
class Step:
    id: str
    enabled: bool


@dataclass(frozen=True, slots=True)
class RuleFamily:
    id: str
    enabled: bool


@dataclass(frozen=True, slots=True)
class RuleSpec:
    """What a rule family of a member needs, and how it can be switched off."""

    id: str
    steps: tuple[str, ...]
    # Tools whose alerts the rule reads as its second source (G2: Bandit's rating).
    sources: tuple[str, ...]
    mechanism: str
    # Config keys (dotted, below the language config) or profile fields that carry the rule.
    keys: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class MemberComponents:
    """What a member really runs for one language, read from its config."""

    sources: tuple[Source, ...]
    steps: tuple[str, ...]
    rules: tuple[RuleSpec, ...]
    review_scope: str | None
    review_list: str | None
    language: str = ""
    # True for a priority member: its list is a config key that can be removed or replaced.
    list_is_config_key: bool = False


@dataclass(frozen=True, slots=True)
class Assumption:
    """A typed assumption the cell declares for the trusted-environment mode."""

    id: str
    basis: str


@dataclass(frozen=True, slots=True)
class ThreatModel:
    mode: str
    assumptions: tuple[Assumption, ...] = ()
    analysis_assumptions: str = BLOCKING


@dataclass(frozen=True, slots=True)
class Switch:
    component: str
    id: str
    state: str
    mechanism: str
    detail: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass(frozen=True, slots=True)
class CellConfig:
    cell_id: str
    manifest_sha256: str
    root: Path
    family: str
    cwe: str
    language: str
    arm: str
    # The loaded, hash-verified member, restricted to the cell's language.
    member: AnyProfile
    member_manifest: str
    components: MemberComponents
    sources: tuple[Source, ...]
    steps: tuple[Step, ...]
    rule_families: tuple[RuleFamily, ...]
    merge: bool
    review_scope: bool
    list_policy: str
    threat_model: ThreatModel
    safety_policy: str | None
    specification_sha256: str
    # The effective state of every component (`effective_switches`).
    switches: tuple[Switch, ...]

    @property
    def a2_equivalent(self) -> bool:
        """True when the cell changes nothing: it is the member profile, as measured."""
        return (
            all(switch.state == ON and switch.mechanism == NONE for switch in self.switches)
            and self.safety_policy is None
            and self.threat_model.mode == AS_MEASURED
        )

    def state_of(self, component: str, identifier: str) -> str:
        for switch in self.switches:
            if switch.component == component and switch.id == identifier:
                return switch.state
        raise KeyError(f"{component} {identifier}")

    @property
    def silenced_rules(self) -> frozenset[str]:
        """Rule families that may not filter in this cell (off or fail closed)."""
        return frozenset(
            switch.id
            for switch in self.switches
            if switch.component == "rule_family" and switch.state != ON
        )

    @property
    def disabled_sources(self) -> tuple[Source, ...]:
        return tuple(source for source in self.sources if not source.enabled)

    @property
    def off_tools(self) -> frozenset[str]:
        """Tools every declared source of which is off: the member does not run them."""
        return frozenset(_off_tools(self))

    @property
    def effective_member(self) -> AnyProfile:
        """The member as this cell runs it; the loaded member itself when nothing is switched."""
        return _effective_member(self)


@dataclass(frozen=True, slots=True)
class CellComposite:
    """Cells assembled into one scan: at most one cell per analysis family and language."""

    profile_id: str
    manifest_sha256: str
    root: Path
    cells: tuple[CellConfig, ...]
    specification_sha256: str

    def cell_for(self, family: str, language: str) -> CellConfig | None:
        for cell in self.cells:
            if cell.family == family and cell.language == language:
                return cell
        return None

    def composite_profile(self) -> CompositeProfile:
        """The cells' effective members as a composite the existing machinery can scan.

        The composition is family-composition-v0.3 (a member per family and language, each
        language with its own member that runs the scanners). Cell post-steps (safety policy,
        unified list) are not part of it: run them with `cell_core`.
        """
        for cell in self.cells:
            for tool in sorted(_off_tools(cell)):
                readers = [
                    other.cell_id
                    for other in self.cells
                    if other is not cell
                    and other.language == cell.language
                    and any(s.tool == tool and s.enabled for s in other.sources)
                ]
                if readers:
                    # A language's scanners run once, by its first member: a tool that is
                    # off there would be missing for every other cell of the language.
                    raise CellError(
                        f"Cell {cell.cell_id} switches {tool} off while {', '.join(readers)} "
                        f"of the same language read it"
                    )
        members = tuple((cell.family, cell.effective_member) for cell in self.cells)
        check_member_scopes(members, PRIMARY_PER_LANGUAGE)
        check_language_primaries(members)
        return CompositeProfile(
            profile_id=self.profile_id,
            manifest_sha256=self.manifest_sha256,
            root=self.root,
            members=members,
            composition=PRIMARY_PER_LANGUAGE,
            specification_sha256=self.specification_sha256,
        )


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read(root: Path, relative: str) -> bytes:
    path = (root / relative).resolve()
    if Path(relative).is_absolute() or not path.is_relative_to(root):
        raise CellError(f"Cell path escapes its root: {relative}")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise CellError(f"Cell file unreadable: {relative}") from exc


def _verified(root: Path, manifest: str) -> tuple[bytes, dict[str, Any], dict[str, bytes]]:
    manifest_bytes = _read(root, manifest)
    raw = json.loads(manifest_bytes)
    if not isinstance(raw, dict):
        raise CellError("A cell manifest is a JSON object")
    pins = raw["files"]
    files = {relative: _read(root, relative) for relative in pins}
    for relative, data in files.items():
        if _sha256(data) != pins[relative]:
            raise CellError(f"Cell hash mismatch: {relative}")
    return manifest_bytes, raw, files


# --------------------------------------------------------------------- the member's components


def _semgrep_ids(member: AnyProfile, config: Mapping[str, Any]) -> tuple[str, ...]:
    if isinstance(member, ScanProfile):
        return tuple(member.semgrep_rule_ids[rule["path"]] for rule in config["semgrep_rules"])
    return tuple(
        str(rule.get("canonical_rule_id") or rule["path"]) for rule in config["semgrep_rules"]
    )


def _codeql_ids(member: AnyProfile, config: Mapping[str, Any], language: str) -> tuple[str, ...]:
    """The rule IDs the member's CodeQL queries report, so a source can name a part of them."""
    own = config.get("codeql_query_rules")
    if isinstance(own, dict):
        return tuple(str(own[query]) for query in config["codeql_queries"] if query in own)
    if isinstance(member, ScanProfile):
        queries = set(config["codeql_queries"])
        return tuple(
            str(rule["rule_id"])
            for rule in member.rule_claims.get("rules", [])
            if rule.get("tool") == "codeql"
            and rule.get("language") == language
            and rule.get("query_path") in queries
        )
    if isinstance(member, DetectionProfile):
        other = set(_semgrep_ids(member, config)) | set(
            (config.get("bandit") or {}).get("rules", [])
        )
        return tuple(rule for rule in member.rules[language] if rule not in other)
    return (member.baseline_rule, member.evidence_rule)


def _tool_source(member: AnyProfile, config: Mapping[str, Any], tool: str, language: str) -> Source:
    if tool == "semgrep":
        rules = _semgrep_ids(member, config)
        pins = {rule["path"]: rule["sha256"] for rule in config["semgrep_rules"]}
        rule_set = f"semgrep-pinned-{len(rules)}"
    elif tool == "codeql":
        rules = _codeql_ids(member, config, language)
        pins = dict(config["codeql_query_sha256"])
        pack = config.get("codeql_query_pack") or (
            f"codeql/{language}-queries@"
            f"{(config.get('codeql_bundle') or {}).get(f'{language}_query_pack', 'pinned')}"
        )
        rule_set = f"{pack}:{len(pins)}"
    else:
        entry = config[tool]
        rules = tuple(entry["rules"])
        pins = {entry["config"]["path"]: entry["config"]["sha256"]}
        rule_set = f"{tool}-{entry['version']}-{len(rules)}"
    return Source(
        id=tool, tool=tool, level="B1", rule_set=rule_set, rules=rules, pins=pins, enabled=True
    )


def _priority_rules(
    config: Mapping[str, Any], language: str
) -> tuple[tuple[str, ...], tuple[RuleSpec, ...]]:
    adjudication = config.get("adjudication") or {}
    semgrep = adjudication.get("semgrep_evidence") or {}
    steps: list[str] = []
    rules: list[RuleSpec] = []
    if semgrep:
        steps.append(SEMGREP_EVIDENCE)
    if adjudication.get("codeql_evidence") is not None:
        steps.append(CODEQL_EVIDENCE)
        rules.append(
            RuleSpec(
                G1, (CODEQL_EVIDENCE,), ("codeql",), EXACT_KEY, ("adjudication.codeql_evidence",)
            )
        )
    if adjudication.get("codeql_construction_evidence") is not None:
        steps.append(CODEQL_EVIDENCE)
        rules.append(
            RuleSpec(
                G5,
                (CODEQL_EVIDENCE,),
                ("codeql",),
                EXACT_KEY,
                ("adjudication.codeql_construction_evidence",),
            )
        )
    if "baseline_rule" in semgrep:
        rules.append(
            RuleSpec(
                G3,
                (SEMGREP_EVIDENCE,),
                (),
                EXACT_KEY,
                tuple(
                    f"adjudication.semgrep_evidence.{key}"
                    for key in ("baseline_rule", "evidence_rule", "dead_code_rule")
                ),
            )
        )
    if "constant_rule" in semgrep:
        rules.append(
            RuleSpec(
                G4,
                (SEMGREP_EVIDENCE,),
                (),
                EXACT_KEY,
                ("adjudication.semgrep_evidence.constant_rule",),
            )
        )
    if language == "python" and "bandit" in config.get("scanners", ()):
        # G2 has no key: the project's literal proof and Bandit's rating of the same call.
        rules.append(RuleSpec(G2, (), ("bandit",), VETO, ()))
    if adjudication.get("reasons") is not None and "argv_element_rule" in semgrep:
        rules.append(
            RuleSpec(
                G8,
                (SEMGREP_EVIDENCE,),
                (),
                EXACT_KEY,
                tuple(
                    f"adjudication.semgrep_evidence.{key}"
                    for key in ("argv_element_rule", "argv_constant_rule")
                ),
            )
        )
    if adjudication.get("constant_origin") is not None:
        steps.append(JOERN_CONFIRM)
        rules.append(
            RuleSpec(G9, (JOERN_CONFIRM,), (), EXACT_KEY, ("adjudication.constant_origin",))
        )
    return tuple(dict.fromkeys(steps)), tuple(rules)


def _detection_rules(
    member: DetectionProfile, language: str
) -> tuple[tuple[str, ...], tuple[RuleSpec, ...]]:
    steps: list[str] = []
    rules: list[RuleSpec] = []
    if member.evidence is not None and language in member.evidence.languages:
        steps.append(MEMBER_EVIDENCE)
        rules.append(
            RuleSpec(
                member.evidence.rule, (MEMBER_EVIDENCE,), ("codeql",), EXACT_FIELD, ("evidence",)
            )
        )
    if member.value_evidence is not None and language in member.value_evidence.languages:
        steps.append(MEMBER_EVIDENCE)
        rules.append(
            RuleSpec(
                member.value_evidence.rule,
                (MEMBER_EVIDENCE,),
                ("codeql",),
                EXACT_FIELD,
                ("value_evidence",),
            )
        )
    if member.crosscheck is not None and language in member.crosscheck.languages:
        rules.append(
            RuleSpec(member.crosscheck.rule, (), ("codeql",), EXACT_FIELD, ("crosscheck",))
        )
    if member.barriers is not None and language in member.barriers.languages:
        rules.append(RuleSpec(member.barriers.rule, (), ("codeql",), EXACT_FIELD, ("barriers",)))
    return tuple(dict.fromkeys(steps)), tuple(rules)


def derive_components(member: AnyProfile, language: str) -> MemberComponents:
    """The detection sources, evidence steps and rule families `member` runs for `language`."""
    if language not in member.configs:
        raise CellError(f"Member {member.profile_id} does not configure {language}")
    config = member.configs[language]
    sources = tuple(_tool_source(member, config, tool, language) for tool in config["scanners"])
    if isinstance(member, ScanProfile):
        steps, rules = _priority_rules(config, language)
        review_list = config.get("review_list")
    elif isinstance(member, DetectionProfile):
        steps, rules = _detection_rules(member, language)
        review_list = (
            member.value_evidence.review_list
            if member.value_evidence is not None and language in member.value_evidence.languages
            else None
        )
    else:
        # A safety-evidence profile: the baseline query and the same query with barriers. The
        # rule is the member itself, so it can only be switched off by a veto.
        steps = ()
        rules = (RuleSpec(G1, (), ("codeql",), VETO, ()),)
        review_list = None
    return MemberComponents(
        sources=sources,
        steps=steps,
        rules=rules,
        review_scope=config.get("review_scope"),
        review_list=review_list if isinstance(review_list, str) else None,
        language=language,
        list_is_config_key=isinstance(member, ScanProfile),
    )


def describe_components(member: AnyProfile, language: str) -> dict[str, Any]:
    """The `components` block of a cell that runs `member` as it is (every switch on)."""
    found = derive_components(member, language)
    return {
        "detection_sources": [
            {
                "id": source.id,
                "tool": source.tool,
                "level": source.level,
                "rule_set": source.rule_set,
                "rules": list(source.rules),
                "pins": dict(source.pins),
                "enabled": True,
            }
            for source in found.sources
        ],
        "evidence_steps": [{"id": step, "enabled": True} for step in found.steps],
        "rule_families": [{"id": rule.id, "enabled": True} for rule in found.rules],
        "merge": {"enabled": True},
        "review_scope": {"enabled": True, "scope": found.review_scope},
        "list_policy": {"policy": MEMBER_LIST, "member_list": found.review_list},
        "threat_model": {"mode": AS_MEASURED},
        "safety_policy": None,
    }


# ------------------------------------------------------------------------------- the manifest


def _bool(value: object, what: str) -> bool:
    if not isinstance(value, bool):
        raise CellError(f'{what} needs "enabled": true or false')
    return value


def _declared_sources(raw: Sequence[Any], found: MemberComponents) -> tuple[Source, ...]:
    by_tool: dict[str, Source] = {source.tool: source for source in found.sources}
    sources: list[Source] = []
    claimed: dict[str, list[tuple[str, ...]]] = {}
    for entry in raw:
        tool, identifier, level = entry["tool"], entry["id"], entry["level"]
        real = by_tool.get(tool)
        if real is None:
            raise CellError(f"Detection source {identifier!r}: the member does not run {tool}")
        if level not in LEVELS:
            raise CellError(f"Detection source {identifier!r}: unknown level {level!r}")
        rules = tuple(entry.get("rules") or ())
        if real.rules and not set(rules) <= set(real.rules):
            raise CellError(
                f"Detection source {identifier!r} names rules the member does not run: "
                f"{sorted(set(rules) - set(real.rules))}"
            )
        pins = dict(entry.get("pins") or {})
        for path, sha256 in pins.items():
            if real.pins.get(path) != sha256:
                raise CellError(f"Detection source {identifier!r} pins {path} differently")
        claimed.setdefault(tool, []).append(rules)
        sources.append(
            Source(
                id=identifier,
                tool=tool,
                level=level,
                rule_set=str(entry["rule_set"]),
                rules=rules,
                pins=pins,
                enabled=_bool(entry.get("enabled"), f"Detection source {identifier!r}"),
            )
        )
    if len({source.id for source in sources}) != len(sources):
        raise CellError("Two detection sources share an id")
    for tool, real in by_tool.items():
        sets = claimed.get(tool)
        if sets is None:
            raise CellError(f"The member runs {tool}, which the cell does not declare")
        if len(sets) == 1 and not sets[0]:
            continue
        # Several sources of one tool split its rules: each rule in exactly one of them.
        flat = [rule for rules in sets for rule in rules]
        if any(not rules for rules in sets) or len(set(flat)) != len(flat):
            raise CellError(f"The sources of {tool} overlap or one of them names no rule")
        if real.rules and set(flat) != set(real.rules):
            raise CellError(f"The sources of {tool} do not cover the rules the member runs")
    return tuple(sources)


def _threat_model(raw: Mapping[str, Any], safety_policy: str | None) -> ThreatModel:
    mode = raw.get("mode")
    if mode not in THREAT_MODES:
        raise CellError(f"Unknown threat-model mode: {mode!r}")
    assumptions = tuple(
        Assumption(id=str(entry["id"]), basis=str(entry.get("basis") or "").strip())
        for entry in raw.get("assumptions") or ()
    )
    reading = raw.get("analysis_assumptions", BLOCKING)
    if reading not in ANALYSIS_ASSUMPTIONS:
        raise CellError(f"Unknown reading of analysis assumptions: {reading!r}")
    if mode == AS_MEASURED:
        if safety_policy is not None or assumptions or "analysis_assumptions" in raw:
            raise CellError("The as-measured mode has no safety policy and declares no assumption")
        return ThreatModel(mode)
    if safety_policy is None:
        raise CellError(f"Threat-model mode {mode!r} needs a safety policy")
    if mode == CAUTIOUS and assumptions:
        raise CellError("The cautious mode trusts nothing: it declares no assumption")
    if mode == TRUSTED_ENVIRONMENT:
        if not assumptions:
            raise CellError("The trusted-environment mode must declare its assumptions")
        if any(not assumption.id or not assumption.basis for assumption in assumptions):
            raise CellError("Every declared assumption needs an id and a stated basis")
        if len({assumption.id for assumption in assumptions}) != len(assumptions):
            raise CellError("An assumption is declared twice")
    return ThreatModel(mode, assumptions, reading)


def effective_switches(
    found: MemberComponents,
    sources: Sequence[Source],
    steps: Sequence[Step],
    rule_families: Sequence[RuleFamily],
    *,
    merge: bool,
    review_scope: bool,
    list_policy: str,
) -> tuple[Switch, ...]:
    """The effective state of every component, with the mechanism that produces it."""
    switches: list[Switch] = []
    tool_on = {
        tool: any(s.enabled for s in sources if s.tool == tool)
        for tool in {s.tool for s in sources}
    }
    for source in sources:
        whole = not source.rules
        switches.append(
            Switch(
                "detection_source",
                source.id,
                ON if source.enabled else OFF,
                NONE if source.enabled else EXACT_INPUT,
                None
                if source.enabled
                else (
                    f"alerts of {source.tool} removed before the merge"
                    if whole
                    else f"alerts of {len(source.rules)} rule(s) of {source.tool} removed before "
                    "the merge"
                ),
            )
        )
    declared_steps = {step.id: step.enabled for step in steps}
    declared_rules = {rule.id: rule.enabled for rule in rule_families}
    consumers: dict[str, list[str]] = {}
    for spec in found.rules:
        for step in spec.steps:
            consumers.setdefault(step, []).append(spec.id)
    step_state: dict[str, tuple[str, str, str | None]] = {}
    for step in found.steps:
        needed = STEP_NEEDS_SOURCE.get(step)
        using = consumers.get(step, [])
        if not declared_steps[step]:
            step_state[step] = (OFF, EXACT_KEY, "switched off")
        elif needed is not None and not tool_on.get(needed, False):
            step_state[step] = (OFF, EXACT_KEY, f"detection source {needed} is off")
        elif using and all(not declared_rules[rule] for rule in using):
            # With every rule family that reads the step off, the step does not run.
            step_state[step] = (OFF, EXACT_KEY, "no rule family reads it")
        else:
            step_state[step] = (ON, NONE, None)
    for step in found.steps:
        state, mechanism, detail = step_state[step]
        switches.append(Switch("evidence_step", step, state, mechanism, detail))
    for spec in found.rules:
        if not declared_rules[spec.id]:
            switches.append(
                Switch(
                    "rule_family",
                    spec.id,
                    OFF,
                    spec.mechanism,
                    "units it filtered are put back under review (upper bound)"
                    if spec.mechanism == VETO
                    else f"{', '.join(spec.keys)} removed",
                )
            )
            continue
        missing = [step for step in spec.steps if step_state[step][0] != ON]
        missing += [tool for tool in spec.sources if not tool_on.get(tool, False)]
        if missing:
            # On in the manifest, but what it needs is off: it must not filter.
            switches.append(
                Switch(
                    "rule_family",
                    spec.id,
                    FAIL_CLOSED,
                    spec.mechanism if spec.keys else VETO,
                    f"needs {', '.join(missing)}, which is off",
                )
            )
        else:
            switches.append(Switch("rule_family", spec.id, ON, NONE))
    switches.append(
        Switch(
            "merge",
            "merge",
            ON if merge else OFF,
            NONE if merge else POST_STEP,
            None if merge else "one unit per alert, each inheriting its merged unit's assessment",
        )
    )
    if found.review_scope is not None:
        switches.append(
            Switch(
                "review_scope",
                found.review_scope,
                ON if review_scope else OFF,
                NONE if review_scope else EXACT_KEY,
                None if review_scope else "review_scope removed",
            )
        )
    if list_policy == MEMBER_LIST:
        switches.append(Switch("list_policy", found.review_list or NO_LIST, ON, NONE))
    elif list_policy == NO_LIST:
        switches.append(
            Switch(
                "list_policy",
                NO_LIST,
                ON,
                NONE
                if found.review_list is None
                else (EXACT_KEY if found.list_is_config_key else POST_STEP),
                None if found.review_list is None else f"{found.review_list} removed",
            )
        )
    elif list_policy.startswith(SPLIT_PREFIX):
        chosen = list_policy.removeprefix(SPLIT_PREFIX)
        same = chosen == found.review_list
        switches.append(
            Switch(
                "list_policy",
                chosen,
                ON,
                NONE if same else EXACT_KEY,
                None if same else f"review_list set to {chosen} instead of {found.review_list}",
            )
        )
    else:
        switches.append(
            Switch(
                "list_policy",
                list_policy,
                ON,
                POST_STEP,
                ("one list, not ranked" if list_policy == UNIFIED_PLAIN else "one ranked list")
                + (f"; {found.review_list} removed" if found.review_list is not None else ""),
            )
        )
    return tuple(switches)


def _components(
    raw: Mapping[str, Any], found: MemberComponents
) -> tuple[
    tuple[Source, ...],
    tuple[Step, ...],
    tuple[RuleFamily, ...],
    bool,
    bool,
    str,
    ThreatModel,
    str | None,
]:
    sources = _declared_sources(raw["detection_sources"], found)
    if not any(source.enabled for source in sources):
        raise CellError("A cell with every detection source off detects nothing")
    steps = tuple(
        Step(str(entry["id"]), _bool(entry.get("enabled"), f"Evidence step {entry['id']!r}"))
        for entry in raw["evidence_steps"]
    )
    if [step.id for step in steps] != list(found.steps):
        raise CellError(
            f"Evidence steps differ from the member's: declared {[s.id for s in steps]}, "
            f"member {list(found.steps)}"
        )
    rules = tuple(
        RuleFamily(str(entry["id"]), _bool(entry.get("enabled"), f"Rule family {entry['id']!r}"))
        for entry in raw["rule_families"]
    )
    if [rule.id for rule in rules] != [spec.id for spec in found.rules]:
        raise CellError(
            f"Rule families differ from the member's: declared {[r.id for r in rules]}, "
            f"member {[spec.id for spec in found.rules]}"
        )
    merge = _bool(raw["merge"].get("enabled"), "The merge step")
    scope = raw["review_scope"]
    if scope.get("scope") != found.review_scope:
        raise CellError(
            f"Review scope differs from the member's: {scope.get('scope')!r} != "
            f"{found.review_scope!r}"
        )
    review_scope = _bool(scope.get("enabled"), "The review scope")
    if found.review_scope is None and not review_scope:
        raise CellError("The member has no review scope to switch off")
    listing = raw["list_policy"]
    policy = listing.get("policy")
    if isinstance(policy, str) and policy.startswith(SPLIT_PREFIX):
        # Another registered split of the same language instead of the member's own.
        chosen = policy.removeprefix(SPLIT_PREFIX)
        if not found.list_is_config_key or REVIEW_LIST_LANGUAGE_OF.get(chosen) != found.language:
            raise CellError(f"Review list {chosen!r} is not defined for this member and language")
    elif policy not in LIST_POLICIES:
        raise CellError(f"Unknown list policy: {policy!r}")
    if listing.get("member_list") != found.review_list:
        raise CellError(
            f"The member's list differs: {listing.get('member_list')!r} != {found.review_list!r}"
        )
    safety_policy = raw.get("safety_policy")
    if safety_policy is not None and safety_policy not in SAFETY_POLICIES:
        raise CellError(f"Unknown safety policy: {safety_policy!r}")
    threat_model = _threat_model(raw["threat_model"], safety_policy)
    return sources, steps, rules, merge, review_scope, policy, threat_model, safety_policy


def load_cell(
    root: Path, manifest: str, *, member_root: Path | None = None, member: AnyProfile | None = None
) -> CellConfig:
    """Verify the cell manifest and its member, then return the cell.

    The member is loaded by `profile.load_member_profile` from `root`, or from `member_root` when
    a candidate's member lives in another checkout (`app.scanners.candidates`), or is handed in
    already loaded (`member`); in every case its manifest hash must equal the cell's pin.
    """
    root = root.resolve()
    try:
        manifest_bytes, raw, files = _verified(root, manifest)
        if raw.get("kind") != CELL_KIND or raw.get("schema") != CELL_SCHEMA:
            raise CellError("Not a cell manifest of schema 1")
        language = raw["language"]
        entry = raw["member"]
        if member is None:
            base = (member_root or root).resolve()
            loaded = load_member_profile(base, entry["profile"])
        else:
            loaded = member
        if loaded.profile_id != entry["profile_id"]:
            raise CellError(f"Member {entry['profile']} is not profile {entry['profile_id']}")
        if loaded.manifest_sha256 != entry["sha256"]:
            raise CellError(
                f"Member {entry['profile_id']} differs from the cell's pin: "
                f"{loaded.manifest_sha256} != {entry['sha256']}"
            )
        if language not in loaded.configs:
            raise CellError(f"Member {loaded.profile_id} does not configure {language}")
        view = loaded if list(loaded.configs) == [language] else language_view(loaded, [language])
        found = derive_components(view, language)
        sources, steps, rules, merge, scope, policy, threat, safety = _components(
            raw["components"], found
        )
        specification = raw["specification"]
        if specification not in files:
            raise CellError(f"Cell does not pin {specification}")
        for key in ("cell_id", "family", "cwe", "arm"):
            if not isinstance(raw[key], str) or not raw[key]:
                raise CellError(f"A cell names its {key}")
        return CellConfig(
            cell_id=raw["cell_id"],
            manifest_sha256=_sha256(manifest_bytes),
            root=root,
            family=raw["family"],
            cwe=raw["cwe"],
            language=language,
            arm=raw["arm"],
            member=view,
            member_manifest=entry["profile"],
            components=found,
            sources=sources,
            steps=steps,
            rule_families=rules,
            merge=merge,
            review_scope=scope,
            list_policy=policy,
            threat_model=threat,
            safety_policy=safety,
            specification_sha256=_sha256(files[specification]),
            switches=effective_switches(
                found,
                sources,
                steps,
                rules,
                merge=merge,
                review_scope=scope,
                list_policy=policy,
            ),
        )
    except (KeyError, TypeError, AttributeError, json.JSONDecodeError) as exc:
        raise CellError(f"Malformed cell manifest: {exc!r}") from exc


def load_cell_composite(root: Path, manifest: str) -> CellComposite:
    """Verify the pinned cell manifests and load every cell with `load_cell`."""
    root = root.resolve()
    try:
        manifest_bytes, raw, files = _verified(root, manifest)
        if raw.get("kind") != CELL_COMPOSITE_KIND or raw.get("schema") != CELL_SCHEMA:
            raise CellError("Not a cell composite of schema 1")
        entries = raw["cells"]
        if not isinstance(entries, list) or not entries:
            raise CellError("A cell composite needs at least one cell")
        cells: list[CellConfig] = []
        taken: dict[tuple[str, str], str] = {}
        for entry in entries:
            path = entry["cell"]
            if path not in files:
                raise CellError(f"Cell composite does not pin {path}")
            cell = load_cell(root, path)
            if cell.cell_id != entry["cell_id"]:
                raise CellError(f"Cell {path} is not {entry['cell_id']}")
            other = taken.get((cell.family, cell.language))
            if other is not None:
                raise CellError(
                    f"Two cells for {cell.family} on {cell.language}: {other} and {cell.cell_id}"
                )
            taken[(cell.family, cell.language)] = cell.cell_id
            cells.append(cell)
        specification = raw["specification"]
        if specification not in files:
            raise CellError(f"Cell composite does not pin {specification}")
        return CellComposite(
            profile_id=raw["profile_id"],
            manifest_sha256=_sha256(manifest_bytes),
            root=root,
            cells=tuple(cells),
            specification_sha256=_sha256(files[specification]),
        )
    except (KeyError, TypeError, AttributeError, json.JSONDecodeError) as exc:
        raise CellError(f"Malformed cell composite: {exc!r}") from exc


# ------------------------------------------------------------------- cells built without a file


def components_of(cell: CellConfig) -> dict[str, Any]:
    """The `components` block that describes `cell` as it is: what a manifest would declare."""
    return {
        "detection_sources": [
            {
                "id": source.id,
                "tool": source.tool,
                "level": source.level,
                "rule_set": source.rule_set,
                "rules": list(source.rules),
                "pins": dict(source.pins),
                "enabled": source.enabled,
            }
            for source in cell.sources
        ],
        "evidence_steps": [{"id": step.id, "enabled": step.enabled} for step in cell.steps],
        "rule_families": [{"id": rule.id, "enabled": rule.enabled} for rule in cell.rule_families],
        "merge": {"enabled": cell.merge},
        "review_scope": {"enabled": cell.review_scope, "scope": cell.components.review_scope},
        "list_policy": {
            "policy": cell.list_policy,
            "member_list": cell.components.review_list,
        },
        "threat_model": {
            "mode": cell.threat_model.mode,
            "assumptions": [
                {"id": assumption.id, "basis": assumption.basis}
                for assumption in cell.threat_model.assumptions
            ],
            # Named only when it differs from the default, so older descriptions keep their hash.
            **(
                {"analysis_assumptions": cell.threat_model.analysis_assumptions}
                if cell.threat_model.analysis_assumptions != BLOCKING
                else {}
            ),
        },
        "safety_policy": cell.safety_policy,
    }


def _unpinned_sha256(member: AnyProfile, cell_id: str, components: Mapping[str, Any]) -> str:
    """The identity of a cell that has no manifest file: its member and its declared components."""
    described = {"cell_id": cell_id, "member": member.manifest_sha256, "components": components}
    return _sha256(json.dumps(described, sort_keys=True).encode("utf-8"))


def cell_from_member(
    member: AnyProfile,
    language: str,
    *,
    cell_id: str,
    family: str,
    cwe: str,
    arm: str = "A2",
    components: Mapping[str, Any] | None = None,
) -> CellConfig:
    """A cell for an already loaded member, without a manifest file.

    With `components` omitted it runs the member as it is. The cell goes through the same checks
    as a manifest; its `manifest_sha256` is the hash of its description (member hash, cell ID and
    components), since no file pins it. It serves a candidate member that lives in another
    checkout, tests, and ablation runs made from a pinned cell (`reconfigure`).
    """
    try:
        if language not in member.configs:
            raise CellError(f"Member {member.profile_id} does not configure {language}")
        view = member if list(member.configs) == [language] else language_view(member, [language])
        found = derive_components(view, language)
        declared = dict(components or describe_components(view, language))
        sources, steps, rules, merge, scope, policy, threat, safety = _components(declared, found)
        return CellConfig(
            cell_id=cell_id,
            manifest_sha256=_unpinned_sha256(view, cell_id, declared),
            root=member.root,
            family=family,
            cwe=cwe,
            language=language,
            arm=arm,
            member=view,
            member_manifest="",
            components=found,
            sources=sources,
            steps=steps,
            rule_families=rules,
            merge=merge,
            review_scope=scope,
            list_policy=policy,
            threat_model=threat,
            safety_policy=safety,
            specification_sha256="",
            switches=effective_switches(
                found,
                sources,
                steps,
                rules,
                merge=merge,
                review_scope=scope,
                list_policy=policy,
            ),
        )
    except (KeyError, TypeError, AttributeError) as exc:
        raise CellError(f"Malformed cell components: {exc!r}") from exc


def reconfigure(
    cell: CellConfig,
    *,
    cell_id: str,
    arm: str | None = None,
    off: Sequence[tuple[str, str]] = (),
    merge: bool | None = None,
    review_scope: bool | None = None,
    list_policy: str | None = None,
    threat_model: Mapping[str, Any] | None = None,
    safety_policy: str | None = None,
) -> CellConfig:
    """A new, unpinned cell: `cell` with some switches changed, checked like a manifest.

    `off` names components to switch off as (kind, id), kind one of `detection_source`,
    `evidence_step`, `rule_family`. An ablation is this call (or the same edit in a new manifest),
    never a change of code. The result has a new ID and never replaces `cell`.
    """
    if cell_id == cell.cell_id:
        raise CellError("A reconfigured cell needs an ID of its own")
    components = components_of(cell)
    blocks = {
        "detection_source": "detection_sources",
        "evidence_step": "evidence_steps",
        "rule_family": "rule_families",
    }
    for kind, identifier in off:
        if kind not in blocks:
            raise CellError(f"Unknown component kind: {kind!r}")
        entries = [entry for entry in components[blocks[kind]] if entry["id"] == identifier]
        if not entries:
            raise CellError(f"The cell has no {kind} {identifier!r}")
        entries[0]["enabled"] = False
    if merge is not None:
        components["merge"]["enabled"] = merge
    if review_scope is not None:
        components["review_scope"]["enabled"] = review_scope
    if list_policy is not None:
        components["list_policy"]["policy"] = list_policy
    if threat_model is not None:
        components["threat_model"] = dict(threat_model)
    if safety_policy is not None:
        components["safety_policy"] = safety_policy
    return cell_from_member(
        cell.member,
        cell.language,
        cell_id=cell_id,
        family=cell.family,
        cwe=cell.cwe,
        arm=arm or cell.arm,
        components=components,
    )


# ------------------------------------------------------------------------ the effective member


def _drop(config: dict[str, Any], dotted: str) -> None:
    *parents, leaf = dotted.split(".")
    node: Any = config
    for name in parents:
        node = node.get(name) if isinstance(node, dict) else None
        if node is None:
            return
    if isinstance(node, dict):
        node.pop(leaf, None)


def _off_tools(cell: CellConfig) -> set[str]:
    """Tools every declared source of which is off: they do not run at all."""
    return {
        tool
        for tool in {source.tool for source in cell.sources}
        if not any(source.enabled for source in cell.sources if source.tool == tool)
    }


def _effective_member(cell: CellConfig) -> AnyProfile:
    member = cell.member
    states = {(switch.component, switch.id): switch for switch in cell.switches}
    changed = any(
        switch.mechanism in (EXACT_KEY, EXACT_FIELD) and switch.component != "list_policy"
        for switch in cell.switches
    )
    # Only a priority member's list is a config key; any other member's entries are replaced or
    # removed after the member ran (cell_core).
    replace_list = cell.list_policy != MEMBER_LIST and cell.components.list_is_config_key
    if not changed and not replace_list and not _off_tools(cell):
        return member
    config = copy.deepcopy(member.configs[cell.language])
    fields: dict[str, Any] = {}
    for spec in cell.components.rules:
        switch = states[("rule_family", spec.id)]
        if switch.state == ON:
            continue
        if spec.mechanism == EXACT_KEY:
            for key in spec.keys:
                _drop(config, key)
        elif spec.mechanism == EXACT_FIELD:
            fields.update({key: None for key in spec.keys})
    for step in cell.components.steps:
        if states[("evidence_step", step)].state == ON:
            continue
        if step == SEMGREP_EVIDENCE:
            _drop(config, "adjudication.semgrep_evidence")
        elif step == CODEQL_EVIDENCE:
            _drop(config, "adjudication.codeql_evidence")
            _drop(config, "adjudication.codeql_construction_evidence")
        elif step == JOERN_CONFIRM:
            _drop(config, "adjudication.constant_origin")
        else:
            fields.update(evidence=None, value_evidence=None)
    off_tools = _off_tools(cell)
    if off_tools:
        config["scanners"] = [tool for tool in config["scanners"] if tool not in off_tools]
        for tool in off_tools & {"bandit", "eslint"}:
            config.pop(tool, None)
        if "semgrep" in off_tools:
            config["semgrep_rules"] = []
    if cell.components.review_scope is not None and not cell.review_scope:
        config.pop("review_scope", None)
    if replace_list:
        config.pop("review_list", None)
        if cell.list_policy.startswith(SPLIT_PREFIX):
            config["review_list"] = cell.list_policy.removeprefix(SPLIT_PREFIX)
    configs = {**member.configs, cell.language: config}
    if isinstance(member, DetectionProfile):
        return dataclasses.replace(member, configs=configs, **fields)
    return dataclasses.replace(member, configs=configs)


def canonical_rule(rule_id: str, rules: Sequence[str]) -> str | None:
    """The rule of `rules` a reported rule ID stands for (Semgrep prefixes the staged path)."""
    for rule in rules:
        if rule_id == rule or rule_id.endswith("." + rule):
            return rule
    return None


def source_of(cell: CellConfig, tool: str, rule_id: str) -> Source | None:
    """The declared detection source an alert of `tool` with `rule_id` belongs to."""
    candidates = [source for source in cell.sources if source.tool == tool]
    for source in candidates:
        if source.rules and canonical_rule(rule_id, source.rules) is not None:
            return source
    for source in candidates:
        if not source.rules:
            return source
    return None
