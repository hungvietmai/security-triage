"""Hash-verified scan profile: the exact rules, rule claims and policy a scan may use.

A manifest (profiles/<id>/profile.json) names files by repository-relative path and pins
each by SHA-256. It points at the research files themselves rather than copies, so the
worker and the experiments read one source. Nothing is returned unless every pin matches.

Two kinds exist. A priority profile (no "kind") runs Semgrep and CodeQL, optionally with the
screening tools Bandit and ESLint, and ranks units with a priority policy. A "safety-evidence"
profile runs a baseline query and the same query with safety-evidence barriers from one pinned
pack; the evidence query's alerts rank the baseline's.

A third kind, "composite", runs no rules of its own: it pins the manifests of member profiles,
one per analysis family, that are scanned together on one tool run. Each member stays the
profile it is, with its own pinned rules, policy and filter conditions.

A "detection" profile pins queries of the installed standard CodeQL pack by hash and names the
CWEs each of their rules is mapped to. It has no evidence query and no filter condition: every
alert is kept for review. It runs as a member of a composite profile, on the database the
composite's first member created. A detection profile of schema 2 may also run Semgrep with
pinned rule files and Bandit with pinned tests, each in a pass of its own, and names how its
alerts are merged (`units`).

A detection profile of schema 1 may also name a pinned evidence pack (`evidence`): a control
query and an evidence query from the repository, run on the same database in a pass of their
own after the detection queries. Their results are evidence, never alerts; the filter rule the
profile names decides with them which alerts leave the review list
(`path-traversal-js-v0.3`, rule G6). A schema-2 profile may name one only for the rules of
`SCHEMA_2_EVIDENCE_RULES`, and only for Python (`sql-injection-v0.9`, rule G10: the pack confirms
what `app/triage/sql_text_proof.py` proves about a Bandit B608 alert).
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.scanners import bandit_report
from app.scanners.sarif_reader import READERS as SARIF_READERS
from app.scanners.semgrep import TARGET_SELECTIONS


class ProfileError(ValueError):
    """The profile is malformed, incomplete, or a pinned file does not match its hash."""


# Review orders a composite profile may name (app.triage.review_order.EVIDENCE_ORDER).
REVIEW_ORDERS = frozenset({"evidence-order-v1"})
# Review scopes a detection member may declare for its units (app/triage/review_scope.py names the
# same ones; scanners may not import triage, tests/triage/test_review_scope.py keeps the two in
# step). A priority profile's language config may name one too (Python since
# command-injection-v0.9, JavaScript since command-injection-v0.11): it is then applied after
# adjudication (app/triage/scoped_review.py).
REVIEW_SCOPES = frozenset({"review-scope-v1"})
# Languages whose priority config may name a review scope. The scope's file-name patterns are
# Python's; a JavaScript config gets its folder pattern only.
REVIEW_SCOPE_LANGUAGES = frozenset({"python", "javascript"})
# Opt-in Python sink locator versions for priority configs (triage keeps v1 unchanged).
PYTHON_LOCATORS = frozenset({"python-sinks-v2", "python-sinks-v3"})
# Opt-in readers of the JavaScript sink locator's output for priority configs (`javascript_locator`;
# app.triage.sinks_javascript_v2 names the same value, tests/triage/test_sinks_javascript_v2.py
# keeps the two in step). Without the key app.triage.sinks_javascript (v1) reads it, unchanged.
JAVASCRIPT_LOCATORS = frozenset({"javascript-sinks-v2"})
# The only tools a config naming a JavaScript locator may run: no Bandit, whose literal rating is
# the second source of rule G2.
JAVASCRIPT_LOCATOR_SCANNERS = frozenset({"semgrep", "eslint", "codeql"})
# Evidence-backed review lists a priority profile's language config may name
# (app/triage/evidence_list.py names the same ones; tests/triage/test_evidence_list*.py keep the
# two in step). The split runs after adjudication and after the review scope.
REVIEW_LISTS = frozenset(
    {"evidence-list-v1", "evidence-list-v2", "evidence-list-py-v1", "evidence-list-py-v2"}
)
# The one language each list is defined for: v1/v2 stay JavaScript-only, py-v1/py-v2 Python-only.
REVIEW_LIST_LANGUAGE_OF = {
    "evidence-list-v1": "javascript",
    "evidence-list-v2": "javascript",
    "evidence-list-py-v1": "python",
    "evidence-list-py-v2": "python",
}
# Filter rules a schema-2 detection profile may name with an evidence pack, for Python only
# (app.triage.sql_text_evidence: the unit's alerts are Bandit's, the pack is the second source).
SCHEMA_2_EVIDENCE_RULES = frozenset({"G10_SQL_TEXT_NOT_DATA"})
# Adjudication modes a priority profile's language config may name in `adjudication.reasons`
# (app.workflows.scans.analysis.PER_REASON; the ledger is app.triage.adjudicate).
REASON_MODES = frozenset({"per-reason-v1"})
# Rule G9 (`adjudication.constant_origin`): the proofs of app.triage.const_origin a config may ask
# for, and the engines that may confirm them (app.scanners.joern).
ORIGIN_PROOFS = frozenset({"const-origin-v1"})
SECOND_SOURCES = frozenset({"joern"})
# Stored evidence records of decisions (`adjudication.assumption_record`; app.triage.evidence_record
# names the same values, tests/triage/test_evidence_record.py keeps the two in step).
ASSUMPTION_RECORDS = frozenset({"assumption-record-v1"})
# Opt-in rescoping of rules G2/G8 by command form (`adjudication.constant_scope`;
# app.triage.constant_scope names the same values, tests/workflows/scans/test_cwe78_py_v04.py
# keeps the two in step).
CONSTANT_SCOPES = frozenset({"exec-forms-v1"})


@dataclass(frozen=True, slots=True)
class ScanProfile:
    profile_id: str
    manifest_sha256: str
    root: Path
    configs: dict[str, dict[str, Any]]
    # Pinned rule path -> the rule ID its YAML defines (the worker cannot parse YAML).
    semgrep_rule_ids: dict[str, str]
    sink_locators: dict[str, Path]
    policy: dict[str, Any]
    # The source YAML's hash: what the policy specification requires assessments to record.
    policy_sha256: str
    specification_sha256: str
    rule_claims: dict[str, Any]
    rule_claims_sha256: str


@dataclass(frozen=True, slots=True)
class EvidenceProfile:
    profile_id: str
    manifest_sha256: str
    root: Path
    configs: dict[str, dict[str, Any]]
    # Directory holding qlpack.yml and the configured queries, under `root`.
    query_pack: Path
    baseline_rule: str
    evidence_rule: str
    policy_id: str
    policy_version: str
    # Hash of the evidence library: what assessments record as their policy.
    policy_sha256: str
    specification_sha256: str


@dataclass(frozen=True, slots=True)
class DetectionEvidence:
    """A detection profile's evidence pack: what its filter rule reads, run after detection."""

    # The filter rule that reads the evidence, as recorded in decisions (e.g. G6_...).
    rule: str
    version: str
    languages: tuple[str, ...]
    # Directory holding qlpack.yml and the queries, under the profile's root.
    query_pack: Path
    # Query path in the pack -> SHA-256, checked again when the queries run.
    queries: dict[str, str]
    # The control query reports every alert the pack examined; the evidence query what it proved.
    control_rule: str
    evidence_rule: str
    # Detection rules whose alerts the filter rule may decide about; any other alert is kept.
    filterable_rules: tuple[str, ...]
    timeout_seconds: int


@dataclass(frozen=True, slots=True)
class ValueEvidence:
    """Measured SQL value evidence and the Python review list it supplies."""

    rule: str
    version: str
    languages: tuple[str, ...]
    query_pack: Path
    queries: dict[str, str]
    text_rule: str
    call_rule: str
    timeout_seconds: int
    pyright_version: str
    pyright_timeout_seconds: int
    review_list: str


@dataclass(frozen=True, slots=True)
class DetectionBarriers:
    """A schema-2 detection profile whose own pack holds a baseline query and the same query
    with proven barriers: the family's safety evidence, read on merged units."""

    # The filter rule as recorded in decisions (G1_CODEQL_SAFETY_EVIDENCE, as path-traversal-v0.5).
    rule: str
    languages: tuple[str, ...]
    # The baseline query's alerts are the member's CodeQL alerts; the evidence query's results
    # stay in the unit of the alert they belong to and are never reasons by themselves.
    baseline_rule: str
    evidence_rule: str


@dataclass(frozen=True, slots=True)
class DetectionCrosscheck:
    """A detection profile whose own query describes pairs of steps, and the rule checking them."""

    # The filter rule that cross-checks the described steps, as recorded in decisions (G7_...).
    rule: str
    version: str
    languages: tuple[str, ...]
    # The detection rule whose results describe a gate and the readers of the same input.
    pair_rule: str


@dataclass(frozen=True, slots=True)
class DetectionProfile:
    """Detect and keep: pinned queries of the standard CodeQL pack, no evidence, no filter."""

    profile_id: str
    manifest_sha256: str
    root: Path
    configs: dict[str, dict[str, Any]]
    # Language -> rule ID -> the CWEs the pinned rule is mapped to; a rule may map to several.
    rules: dict[str, dict[str, list[str]]]
    # The one tier every unit of this profile gets; the profile has no ranking policy.
    priority: str
    policy_id: str
    policy_version: str
    # Hash of the specification: what assessments record as their policy.
    policy_sha256: str
    specification_sha256: str
    # How alerts of several tools are merged; None (schema 1): one unit per reported location.
    unit_merge: str | None = None
    # An evidence pack and the filter rule that reads it; None: every alert is kept.
    evidence: DetectionEvidence | None = None
    # A cross-check of the steps the profile's own query describes; None: no such rule.
    crosscheck: DetectionCrosscheck | None = None
    # Safety evidence of the profile's own pack on merged units; None: no such rule.
    barriers: DetectionBarriers | None = None
    value_evidence: ValueEvidence | None = None


AnyProfile = ScanProfile | EvidenceProfile | DetectionProfile

# The one safety policy and the one mode a composite profile may name. The policy's other mode
# (trusted environment) needs assumptions declared with a basis and is not a profile setting.
SAFETY_POLICY_VERSIONS = frozenset({"shared-safety-v1"})
SAFETY_POLICY_MODES = frozenset({"cautious"})


@dataclass(frozen=True, slots=True)
class SafetyPolicySpec:
    """`safety_policy` of a composite manifest: the policy's version and its mode."""

    version: str
    mode: str


def _safety_policy(raw: object) -> SafetyPolicySpec | None:
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) != {"version", "mode"}:
        raise ProfileError("safety_policy names exactly a version and a mode")
    if raw["version"] not in SAFETY_POLICY_VERSIONS or raw["mode"] not in SAFETY_POLICY_MODES:
        raise ProfileError(f"Unknown safety policy or mode: {raw!r}")
    return SafetyPolicySpec(version=raw["version"], mode=raw["mode"])


@dataclass(frozen=True, slots=True)
class CompositeProfile:
    """Member profiles scanned together; `members` is (analysis family, profile), in order."""

    profile_id: str
    manifest_sha256: str
    root: Path
    members: tuple[tuple[str, AnyProfile], ...]
    # Names how members are combined; recorded with every scan (see workflows/scans/families).
    composition: str
    specification_sha256: str
    # The default order of the review list (`app.triage.review_order`); None keeps the queue.
    review_order: str | None = None
    # The safety policy that reviews every rule's proposal to filter a unit and the mode it is
    # read in (`workflows/scans/policy_step`); None: the members' decisions stand as they are.
    safety_policy: SafetyPolicySpec | None = None

    @property
    def configs(self) -> dict[str, dict[str, Any]]:
        """Language configs of the member that runs the scanners: the languages a scan covers.

        Under PRIMARY_PER_LANGUAGE each language has its own such member; the languages are then
        given in name order, whatever the order of the members.
        """
        if self.composition != PRIMARY_PER_LANGUAGE:
            return self.members[0][1].configs
        configs = {
            language: config
            for _, member in self.members
            if isinstance(member, ScanProfile)
            for language, config in member.configs.items()
        }
        return dict(sorted(configs.items()))


LoadedProfile = AnyProfile | CompositeProfile
# How the members of a composite may share an analysis family (workflows/scans/families.py).
# Up to family-composition-v0.1 a family has one member. family-composition-v0.2 gives a family
# one member per language, so one family (CWE-22) can have a Python and a JavaScript member.
ONE_MEMBER_PER_FAMILY = "family-composition-v0.1"
ONE_MEMBER_PER_FAMILY_AND_LANGUAGE = "family-composition-v0.2"
# family-composition-v0.3 (multi-cwe-v0.28): a member entry of the composite manifest may name the
# languages it serves, and each language has its own member that runs the scanners. One family
# (CWE-78) can then have a Python and a JavaScript priority member.
PRIMARY_PER_LANGUAGE = "family-composition-v0.3"
# Compositions under which a family has one member per language.
PER_LANGUAGE_COMPOSITIONS = frozenset({ONE_MEMBER_PER_FAMILY_AND_LANGUAGE, PRIMARY_PER_LANGUAGE})


def check_member_scopes(members: Sequence[tuple[str, AnyProfile]], composition: str) -> None:
    """Refuse members whose scopes overlap: two of one family, or of one family and language.

    A member's languages are those its manifest configures. Under a composition that allows a
    member per language, the error names the family, the language and both profiles.
    """
    if composition not in PER_LANGUAGE_COMPOSITIONS:
        families = [family for family, _ in members]
        if len(set(families)) != len(families):
            raise ProfileError("A composite profile takes one member per analysis family")
        return
    taken: dict[tuple[str, str], str] = {}
    for family, member in members:
        for language in member.configs:
            other = taken.get((family, language))
            if other is not None:
                raise ProfileError(
                    f"Analysis family {family!r} has two members for {language}: "
                    f"{other} and {member.profile_id}"
                )
            taken[(family, language)] = member.profile_id


def language_primary(
    members: Sequence[tuple[str, AnyProfile]], language: str
) -> ScanProfile | None:
    """The member that runs the scanners for `language`, or None."""
    for _, member in members:
        if isinstance(member, ScanProfile) and language in member.configs:
            return member
    return None


def check_language_primaries(members: Sequence[tuple[str, AnyProfile]]) -> None:
    """Under PRIMARY_PER_LANGUAGE: a member runs the scanners, and no language has two of them."""
    taken: dict[str, str] = {}
    for _, member in members:
        if not isinstance(member, ScanProfile):
            continue
        for language in member.configs:
            if language in taken:
                raise ProfileError(
                    f"Two members run the scanners for {language}: "
                    f"{taken[language]} and {member.profile_id}"
                )
            taken[language] = member.profile_id
    if not taken:
        raise ProfileError("A composite profile needs a member that runs the scanners")


def language_view(member: AnyProfile, languages: object) -> AnyProfile:
    """`member` serving only `languages`: the same manifest, fewer language configs."""
    if (
        not isinstance(languages, list)
        or not languages
        or len(set(languages)) != len(languages)
        or any(language not in member.configs for language in languages)
    ):
        raise ProfileError(
            f"Member {member.profile_id} is given languages it does not configure: {languages!r}"
        )
    kept = {name: config for name, config in member.configs.items() if name in languages}
    return dataclasses.replace(member, configs=kept)


def check_member_target_selections(
    members: Sequence[tuple[str, AnyProfile]], *, per_language: bool = False
) -> None:
    """Refuse a member whose declared Semgrep target selection differs from the first member's.

    The first member's pipeline writes its selection into the shared source before any tool runs,
    and a member's own Semgrep pass runs later on the same folder. A member that declares a
    selection applies it itself, so it reads the same files alone and in the composite; two
    different selections cannot both hold. A member that declares none reads whatever the folder
    holds (deviation D1 of artifacts/cwe89-repo-eval, kept for the profiles already measured).
    """
    if not members:
        return
    first = members[0][1]
    for _, member in members[1:]:
        for language, config in member.configs.items():
            primary = language_primary(members, language) if per_language else first
            if primary is None or member is primary:
                continue
            selection = config.get("semgrep_target_selection")
            if selection is None or language not in primary.configs:
                continue
            ruling = primary.configs[language].get("semgrep_target_selection")
            if ruling != selection:
                raise ProfileError(
                    f"Member {member.profile_id} selects Semgrep targets {selection!r} for "
                    f"{language}, but {primary.profile_id} selects {ruling!r}"
                )


# Scanners a priority profile's language config may add to Semgrep and CodeQL.
SCREENING_TOOLS = ("bandit", "eslint")
EVIDENCE_KIND = "safety-evidence"
DETECTION_KIND = "detection"
COMPOSITE_KIND = "composite"
# Tiers a detection profile may give its units.
DETECTION_PRIORITIES = ("P1", "P2", "U", "P3", "P4")
# Tools a schema-2 detection profile may run; CodeQL is required and runs on the shared database.
DETECTION_TOOLS = ("semgrep", "bandit", "codeql")
# Ways a schema-2 detection profile may merge alerts (see app.workflows.scans.sql_sites).
DETECTION_UNIT_MERGES = (
    "sql-call-site-v1",
    "sql-call-site-v2",
    "sql-call-site-v3",
    # Python members of other families (app.workflows.scans.call_sites): alerts merged at a located
    # file-access call (CWE-22) or HTML-output call (CWE-79). Opt-in; the SQL modes are unchanged.
    "path-call-site-v1",
    "html-call-site-v1",
)


def _detection_tools(
    config: dict[str, Any], files: dict[str, bytes], manifest_files: dict[str, str]
) -> None:
    """Check the Semgrep rules and Bandit configuration of a schema-2 detection config."""
    scanners = config["scanners"]
    if "codeql" not in scanners or any(tool not in DETECTION_TOOLS for tool in scanners):
        raise ProfileError("A detection profile runs CodeQL, optionally with Semgrep and Bandit")
    if len(set(scanners)) != len(scanners):
        raise ProfileError("A detection profile lists a tool twice")
    rules = config["semgrep_rules"]
    if ("semgrep" in scanners) != bool(rules):
        raise ProfileError("Config must both list Semgrep and pin its rules")
    for rule in rules:
        _pinned(files, rule["path"])
        if manifest_files[rule["path"]] != rule["sha256"]:
            raise ProfileError(f"Config and profile pin {rule['path']} differently")
        for key in ("rule_id", "canonical_rule_id"):
            if not isinstance(rule.get(key), str) or not rule[key]:
                raise ProfileError(f"Semgrep rule {rule['path']} names no {key}")
    if ("bandit" in scanners) != ("bandit" in config):
        raise ProfileError("Config must both list and configure bandit")
    if "bandit" in config:
        bandit = config["bandit"]
        if not bandit["version"] or not bandit["rules"]:
            raise ProfileError("Config names no version or rules for bandit")
        if bandit.get("report", bandit_report.SARIF) not in bandit_report.REPORTS:
            raise ProfileError(f"Unknown Bandit report: {bandit.get('report')!r}")
        _pinned(files, bandit["config"]["path"])
        if manifest_files[bandit["config"]["path"]] != bandit["config"]["sha256"]:
            raise ProfileError(f"Config and profile pin {bandit['config']['path']} differently")


# Tools whose member pass may get a time limit of its own (`pass_timeout_seconds`); the CodeQL
# pass keeps `timeout_seconds`.
PASS_TIMEOUT_TOOLS = ("semgrep", "bandit")
# The filter rules a schema-2 detection profile may name for the safety evidence of its own pack.
BARRIER_RULES = frozenset({"G1_CODEQL_SAFETY_EVIDENCE"})


def pass_timeout_seconds(config: Mapping[str, Any], tool: str) -> int:
    """The time limit of a member's pass of `tool`: its own when the config names one."""
    return int((config.get("pass_timeout_seconds") or {}).get(tool, config["timeout_seconds"]))


def _detection_pass_timeouts(config: dict[str, Any]) -> None:
    """Check the optional per-tool time limits of a schema-2 detection config."""
    limits = config.get("pass_timeout_seconds")
    if limits is None:
        return
    if not isinstance(limits, dict) or not limits:
        raise ProfileError("pass_timeout_seconds names no tool")
    for tool, seconds in limits.items():
        if tool not in PASS_TIMEOUT_TOOLS or tool not in config["scanners"]:
            raise ProfileError(f"No member pass of {tool!r} to give a time limit")
        if not isinstance(seconds, int) or isinstance(seconds, bool) or seconds <= 0:
            raise ProfileError(f"Time limit of the {tool} pass is not a positive number")


_QUERY_ID = re.compile(rb"^\s*\*\s*@id\s+(\S+)\s*$", re.MULTILINE)


def _detection_barriers(
    raw: dict[str, Any],
    configs: dict[str, dict[str, Any]],
    rules: dict[str, dict[str, list[str]]],
    unit_merge: str | None,
    files: dict[str, bytes],
    root: Path,
) -> DetectionBarriers | None:
    """The safety evidence a schema-2 detection profile reads from its own pack; or None."""
    spec = raw.get("barrier_evidence")
    if spec is None:
        return None
    if raw.get("schema", 1) != 2 or raw.get("evidence") is not None:
        raise ProfileError("Only a schema-2 detection profile without evidence pack reads barriers")
    if spec["rule"] not in BARRIER_RULES or list(spec["languages"]) != ["python"]:
        raise ProfileError("Barrier evidence is G1_CODEQL_SAFETY_EVIDENCE, for Python")
    if unit_merge != "path-call-site-v1":
        raise ProfileError("Barrier evidence is read on units merged at file-access calls")
    baseline, evidence = spec["baseline_rule"], spec["evidence_rule"]
    mapped = rules.get("python", {})
    if baseline == evidence or baseline not in mapped or evidence not in mapped:
        raise ProfileError("Barrier evidence names two different pinned rules")
    pack = configs["python"].get("codeql_query_pack")
    if not isinstance(pack, str):
        raise ProfileError("Barrier evidence comes from the profile's own query pack")
    # Both queries must be among those the pass runs: an evidence query that never ran reports
    # nothing, and silence would then be read as the refutation of every flow.
    ran: set[str] = set()
    for query in configs["python"]["codeql_queries"]:
        declared = _QUERY_ID.search(_pinned(files, f"{pack}/{query}"))
        if declared is not None:
            ran.add(declared.group(1).decode("utf-8", errors="replace"))
    if baseline not in ran or evidence not in ran:
        raise ProfileError("Barrier evidence needs both of its queries in codeql_queries")
    # The queries import the pack's libraries: a library that is not pinned could change what
    # the evidence query proves without changing any checked hash.
    for library in sorted((root / pack).rglob("*.qll")):
        _pinned(files, library.relative_to(root).as_posix())
    return DetectionBarriers(
        rule=spec["rule"], languages=("python",), baseline_rule=baseline, evidence_rule=evidence
    )


def _detection_rule_ids(config: dict[str, Any]) -> set[str]:
    """The rule IDs a schema-2 detection config can report, as canonical pinned IDs."""
    ids = {rule["canonical_rule_id"] for rule in config["semgrep_rules"]}
    ids |= set(config.get("bandit", {}).get("rules", []))
    return ids


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read(root: Path, relative: str) -> bytes:
    path = (root / relative).resolve()
    if Path(relative).is_absolute() or not path.is_relative_to(root):
        raise ProfileError(f"Profile path escapes its root: {relative}")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise ProfileError(f"Profile file unreadable: {relative}") from exc


def _verified(root: Path, manifest: str) -> tuple[bytes, dict[str, Any], dict[str, bytes]]:
    """The manifest bytes, its parsed JSON and every pinned file, all hashes checked."""
    manifest_bytes = _read(root, manifest)
    raw = json.loads(manifest_bytes)
    pins: dict[str, str] = raw["files"]
    files = {relative: _read(root, relative) for relative in pins}
    for relative, data in files.items():
        if _sha256(data) != pins[relative]:
            raise ProfileError(f"Profile hash mismatch: {relative}")
    return manifest_bytes, raw, files


def _pinned(files: dict[str, bytes], relative: str) -> bytes:
    if relative not in files:
        raise ProfileError(f"Profile does not pin {relative}")
    return files[relative]


def _kind(root: Path, manifest: str) -> object:
    try:
        return json.loads(_read(root.resolve(), manifest)).get("kind")
    except (AttributeError, json.JSONDecodeError) as exc:
        raise ProfileError(f"Malformed scan profile: {exc!r}") from exc


def load_member_profile(root: Path, manifest: str) -> AnyProfile:
    """Load a profile that scans by itself; its "kind" field selects the loader."""
    kind = _kind(root, manifest)
    if kind == EVIDENCE_KIND:
        return load_evidence_profile(root, manifest)
    if kind == DETECTION_KIND:
        return load_detection_profile(root, manifest)
    if kind is not None:
        raise ProfileError(f"Unknown profile kind: {kind!r}")
    return load_profile(root, manifest)


def load_any_profile(root: Path, manifest: str) -> LoadedProfile:
    """Load a profile of any kind; its "kind" field selects the loader."""
    if _kind(root, manifest) == COMPOSITE_KIND:
        return load_composite_profile(root, manifest)
    return load_member_profile(root, manifest)


def load_composite_profile(root: Path, manifest: str) -> CompositeProfile:
    """Verify the pinned member manifests, then load every member with its own loader.

    The composite pins each member's manifest by hash and the member's loader verifies what
    that manifest pins, so a scan uses exactly the bytes the member profile uses alone. The
    first member runs the scanners; a member cannot itself be a composite.
    """
    root = root.resolve()
    try:
        manifest_bytes, raw, files = _verified(root, manifest)
        if raw.get("kind") != COMPOSITE_KIND or raw.get("schema") != 2:
            raise ProfileError("Not a composite profile of schema 2")
        entries = raw["members"]
        if not isinstance(entries, list) or not entries:
            raise ProfileError("A composite profile needs at least one member")
        members: list[tuple[str, AnyProfile]] = []
        for entry in entries:
            family, path = entry["family"], entry["profile"]
            if not isinstance(family, str) or not family or not isinstance(path, str):
                raise ProfileError("A member needs an analysis family and a profile manifest")
            _pinned(files, path)
            member = load_member_profile(root, path)
            if entry["profile_id"] != member.profile_id:
                raise ProfileError(f"Member {path} is not profile {entry['profile_id']}")
            if "languages" in entry:
                # A member restricted to some of its languages (family-composition-v0.3).
                if raw.get("composition") != PRIMARY_PER_LANGUAGE:
                    raise ProfileError("Only family-composition-v0.3 gives a member its languages")
                member = language_view(member, entry["languages"])
            members.append((family, member))
        composition = raw["composition"]
        if not isinstance(composition, str) or not composition:
            raise ProfileError("A composite profile names its composition version")
        check_member_scopes(members, composition)
        if composition == PRIMARY_PER_LANGUAGE:
            check_language_primaries(members)
        check_member_target_selections(members, per_language=composition == PRIMARY_PER_LANGUAGE)
        review_order = raw.get("review_order")
        if review_order is not None and review_order not in REVIEW_ORDERS:
            raise ProfileError(f"Unknown review order: {review_order!r}")
        return CompositeProfile(
            profile_id=raw["profile_id"],
            manifest_sha256=_sha256(manifest_bytes),
            root=root,
            members=tuple(members),
            composition=composition,
            specification_sha256=_sha256(_pinned(files, raw["specification"])),
            review_order=review_order,
            safety_policy=_safety_policy(raw.get("safety_policy")),
        )
    except (KeyError, TypeError, AttributeError, json.JSONDecodeError) as exc:
        raise ProfileError(f"Malformed scan profile: {exc!r}") from exc


def _detection_evidence(
    raw: dict[str, Any], files: dict[str, bytes], root: Path, rules: dict[str, dict[str, list[str]]]
) -> DetectionEvidence | None:
    """The evidence pack a detection profile names, every query checked; or None."""
    spec = raw.get("evidence")
    if spec is None:
        return None
    if raw.get("schema", 1) != 1 and (
        spec["rule"] not in SCHEMA_2_EVIDENCE_RULES or list(spec["languages"]) != ["python"]
    ):
        raise ProfileError(
            "A schema-2 detection profile may name an evidence pack only for a rule of "
            "SCHEMA_2_EVIDENCE_RULES, for Python"
        )
    pack = spec["query_pack"]
    for name in ("qlpack.yml", "codeql-pack.lock.yml"):
        _pinned(files, f"{pack}/{name}")
    queries = dict(spec["queries"])
    if not queries:
        raise ProfileError("An evidence pack names no query")
    for query, sha256 in queries.items():
        if _sha256(_pinned(files, f"{pack}/{query}")) != sha256:
            raise ProfileError(f"Evidence query {query} differs from its pin")
    languages = tuple(spec["languages"])
    filterable = tuple(spec["filterable_rules"])
    for language in languages:
        if language not in rules:
            raise ProfileError(f"Evidence pack names {language}, which the profile does not scan")
        if not filterable or any(rule not in rules[language] for rule in filterable):
            raise ProfileError("Filterable rules must be detection rules of the profile")
    timeout = spec["timeout_seconds"]
    if not isinstance(timeout, int) or timeout <= 0:
        raise ProfileError("An evidence pack needs a positive timeout")
    return DetectionEvidence(
        rule=spec["rule"],
        version=spec["version"],
        languages=languages,
        query_pack=root / pack,
        queries=queries,
        control_rule=spec["control_rule"],
        evidence_rule=spec["evidence_rule"],
        filterable_rules=filterable,
        timeout_seconds=timeout,
    )


def _value_evidence(
    raw: dict[str, Any], files: dict[str, bytes], root: Path, rules: dict[str, dict[str, list[str]]]
) -> ValueEvidence | None:
    spec = raw.get("value_evidence")
    if spec is None:
        return None
    if raw.get("evidence") is not None:
        raise ProfileError("A profile cannot have both evidence and value_evidence")
    if (
        raw.get("schema") != 2
        or spec["rule"] != "L1_SQL_VALUES_NOT_DATA"
        or spec["languages"] != ["python"]
        or "python" not in rules
        or raw.get("units") != "sql-call-site-v2"
        or spec["review_list"] != "bandit-base-list-v1"
        or spec["text_rule"] != "st/cwe-89-py/sql-text-not-data"
        or spec["call_rule"] != "st/cwe-89-py/sql-call-not-data"
    ):
        raise ProfileError("Value evidence requires L1, Python SQL units and bandit-base-list-v1")
    pack = spec["query_pack"]
    for name in ("qlpack.yml", "codeql-pack.lock.yml", "SqlText.qll"):
        _pinned(files, f"{pack}/{name}")
    queries = dict(spec["queries"])
    if set(queries) != {
        f"queries/{name}.ql"
        for name in ("SqlTextExamined", "SqlTextNotData", "SqlCallExamined", "SqlCallNotData")
    }:
        raise ProfileError("Value evidence needs all four SQL evidence queries")
    for query, sha256 in queries.items():
        if _sha256(_pinned(files, f"{pack}/{query}")) != sha256:
            raise ProfileError(f"Evidence query {query} differs from its pin")
    for key in ("timeout_seconds", "pyright_timeout_seconds"):
        if type(spec[key]) is not int or spec[key] <= 0:
            raise ProfileError(f"Value evidence needs a positive {key}")
    if spec["pyright_version"] != "1.1.414":
        raise ProfileError("Value evidence requires Pyright 1.1.414")
    return ValueEvidence(
        rule=spec["rule"],
        version=spec["version"],
        languages=("python",),
        query_pack=root / pack,
        queries=queries,
        text_rule=spec["text_rule"],
        call_rule=spec["call_rule"],
        timeout_seconds=spec["timeout_seconds"],
        pyright_version=spec["pyright_version"],
        pyright_timeout_seconds=spec["pyright_timeout_seconds"],
        review_list=spec["review_list"],
    )


def _detection_query_pack(config: dict[str, Any], files: dict[str, bytes]) -> None:
    """Check the repository query pack a schema-1 detection config may use instead of the standard
    pack: its manifest, its lock and every configured query are pinned files of the profile."""
    if "codeql_query_pack" not in config:
        return
    pack = config["codeql_query_pack"]
    if not isinstance(pack, str) or not pack.startswith("rules/codeql/"):
        raise ProfileError("A detection query pack lives under rules/codeql/")
    for name in ("qlpack.yml", "codeql-pack.lock.yml"):
        _pinned(files, f"{pack}/{name}")
    for query, sha256 in config["codeql_query_sha256"].items():
        if _sha256(_pinned(files, f"{pack}/{query}")) != sha256:
            raise ProfileError(f"Detection query {query} differs from its pin")


def _detection_crosscheck(
    raw: dict[str, Any], configs: dict[str, dict[str, Any]], rules: dict[str, dict[str, list[str]]]
) -> DetectionCrosscheck | None:
    """The cross-check a schema-1 detection profile names; or None."""
    spec = raw.get("crosscheck")
    if spec is None:
        return None
    if raw.get("schema", 1) != 1 or raw.get("evidence") is not None:
        raise ProfileError(
            "Only a schema-1 detection profile without evidence pack may cross-check"
        )
    languages = tuple(spec["languages"])
    pair_rule = spec["pair_rule"]
    for language in languages:
        if language not in rules or set(rules[language]) != {pair_rule}:
            raise ProfileError("The cross-checked rule must be the only rule of each language")
        if "codeql_query_pack" not in configs[language]:
            raise ProfileError("A cross-checked rule comes from the profile's own query pack")
    return DetectionCrosscheck(
        rule=spec["rule"], version=spec["version"], languages=languages, pair_rule=pair_rule
    )


def load_detection_profile(root: Path, manifest: str) -> DetectionProfile:
    """Verify every pinned file, then return a profile that detects and keeps.

    The queries belong to the installed standard pack, not to the repository, so their bytes
    are checked against the configured hashes when they run (`run_codeql_evidence`).
    """
    root = root.resolve()
    try:
        manifest_bytes, raw, files = _verified(root, manifest)
        if raw.get("kind") != DETECTION_KIND:
            raise ProfileError("Not a detection profile")
        schema = raw.get("schema", 1)
        if schema not in (1, 2):
            raise ProfileError(f"Unknown detection profile schema: {schema!r}")
        configs = {
            language: json.loads(_pinned(files, entry["config"]))
            for language, entry in raw["languages"].items()
        }
        unit_merge = raw.get("units") if schema == 2 else None
        if schema == 2 and unit_merge not in DETECTION_UNIT_MERGES:
            raise ProfileError(f"Unknown way of merging detection units: {unit_merge!r}")
        rules: dict[str, dict[str, list[str]]] = {}
        for language, config in configs.items():
            if schema == 2:
                _detection_tools(config, files, raw["files"])
                # Opt-in: the profile's own pinned pack instead of the standard pack, and a
                # time limit of its own for the Semgrep and Bandit passes.
                _detection_query_pack(config, files)
                _detection_pass_timeouts(config)
            elif config["semgrep_rules"] or config["scanners"] != ["codeql"]:
                raise ProfileError("A detection profile runs CodeQL only")
            else:
                _detection_query_pack(config, files)
            if not config["codeql_queries"] or set(config["codeql_queries"]) != set(
                config["codeql_query_sha256"]
            ):
                raise ProfileError("Detection queries and their hashes differ")
            mapped = raw["rules"].get(language)
            if not isinstance(mapped, dict) or not mapped:
                raise ProfileError(f"A detection profile names no rules for {language}")
            for rule, cwes in mapped.items():
                if (
                    not isinstance(cwes, list)
                    or not cwes
                    or not all(
                        isinstance(cwe, str) and cwe.startswith("CWE-") and cwe[4:].isdigit()
                        for cwe in cwes
                    )
                ):
                    raise ProfileError(f"Rule {rule} names no mapped CWE")
            rules[language] = {rule: list(cwes) for rule, cwes in mapped.items()}
            scope = config.get("review_scope")
            if scope is not None and (schema != 2 or scope not in REVIEW_SCOPES):
                raise ProfileError(f"Unknown review scope for a detection profile: {scope!r}")
            selection = config.get("semgrep_target_selection")
            if selection is not None and (
                schema != 2
                or selection not in TARGET_SELECTIONS
                or "semgrep" not in config["scanners"]
            ):
                raise ProfileError(f"Unknown Semgrep target selection: {selection!r}")
            _check_sarif_reader(config)
            if schema == 2:
                missing = _detection_rule_ids(config) - set(mapped)
                if missing:
                    raise ProfileError(f"No mapped CWE for rules {sorted(missing)}")
        if set(raw["rules"]) != set(configs):
            raise ProfileError("Rules and language configs name different languages")
        priority = raw["priority"]
        if priority not in DETECTION_PRIORITIES:
            raise ProfileError(f"Unknown priority tier: {priority!r}")
        policy = raw["policy"]
        value_evidence = _value_evidence(raw, files, root, rules)
        return DetectionProfile(
            profile_id=raw["profile_id"],
            manifest_sha256=_sha256(manifest_bytes),
            root=root,
            configs=configs,
            rules=rules,
            priority=priority,
            policy_id=policy["id"],
            policy_version=policy["version"],
            policy_sha256=_sha256(_pinned(files, policy["source"])),
            specification_sha256=_sha256(_pinned(files, raw["specification"])),
            unit_merge=unit_merge,
            evidence=_detection_evidence(raw, files, root, rules),
            crosscheck=_detection_crosscheck(raw, configs, rules),
            barriers=_detection_barriers(raw, configs, rules, unit_merge, files, root),
            value_evidence=value_evidence,
        )
    except (KeyError, TypeError, AttributeError, json.JSONDecodeError) as exc:
        raise ProfileError(f"Malformed scan profile: {exc!r}") from exc


def load_evidence_profile(root: Path, manifest: str) -> EvidenceProfile:
    """Verify every pinned file, including each configured query, then return the profile."""
    root = root.resolve()
    try:
        manifest_bytes, raw, files = _verified(root, manifest)
        if raw.get("kind") != EVIDENCE_KIND:
            raise ProfileError("Not a safety-evidence profile")
        pack = raw["query_pack"]
        _pinned(files, f"{pack}/qlpack.yml")
        configs = {
            language: json.loads(_pinned(files, entry["config"]))
            for language, entry in raw["languages"].items()
        }
        for config in configs.values():
            if config["semgrep_rules"] or config["scanners"] != ["codeql"]:
                raise ProfileError("A safety-evidence profile runs CodeQL only")
            _check_sarif_reader(config)
            for query, sha256 in config["codeql_query_sha256"].items():
                if _sha256(_pinned(files, f"{pack}/{query}")) != sha256:
                    raise ProfileError(f"Config and profile pin {query} differently")
        policy = raw["policy"]
        return EvidenceProfile(
            profile_id=raw["profile_id"],
            manifest_sha256=_sha256(manifest_bytes),
            root=root,
            configs=configs,
            query_pack=root / pack,
            baseline_rule=raw["baseline_rule"],
            evidence_rule=raw["evidence_rule"],
            policy_id=policy["id"],
            policy_version=policy["version"],
            policy_sha256=_sha256(_pinned(files, policy["source"])),
            specification_sha256=_sha256(_pinned(files, raw["specification"])),
        )
    except (KeyError, TypeError, AttributeError, json.JSONDecodeError) as exc:
        raise ProfileError(f"Malformed scan profile: {exc!r}") from exc


def _assumption_record_key(config: dict[str, Any]) -> None:
    """Check `adjudication.assumption_record` (app.triage.evidence_record); absent: nothing."""
    record = config.get("adjudication", {}).get("assumption_record")
    if record is not None and record not in ASSUMPTION_RECORDS:
        raise ProfileError(f"Unknown assumption record: {record!r}")


def _constant_scope_key(config: dict[str, Any], *, reasons: Any, origin: Any) -> None:
    """Check `adjudication.constant_scope` (app.triage.constant_scope); absent: nothing."""
    scope = config.get("adjudication", {}).get("constant_scope")
    if scope is None:
        return
    if scope not in CONSTANT_SCOPES:
        raise ProfileError(f"Unknown constant scope: {scope!r}")
    if reasons not in REASON_MODES or config.get("language") != "python":
        raise ProfileError("A constant scope needs per-reason adjudication of Python")
    if origin is not None:
        # Rule G9's proof records no command, so its form cannot be classified.
        raise ProfileError("A constant scope does not apply to the constant-origin proof")


def _check_sarif_reader(config: Mapping[str, Any]) -> None:
    """`sarif_reader` (optional, any language config): the reader of the tools' SARIF logs.

    Without the key every log is read by `sarif.sarif_findings` alone, as for every profile
    measured before; `sarif-reader-v2` is `app.scanners.sarif_reader`.
    """
    reader = config.get("sarif_reader")
    if reader is not None and reader not in SARIF_READERS:
        raise ProfileError(f"Unknown SARIF reader: {reader!r}")


def check_javascript_locator(config: Mapping[str, Any]) -> None:
    """`javascript_locator` (optional, JavaScript configs only): fail closed (CF-10).

    `javascript-sinks-v2` reads located calls whose argument list v1 cannot split (a comment or
    a regular expression holding a bracket) instead of leaving them out. A call v1 leaves out
    makes the run partial, and a partial run lets no rule that needs a complete run filter. The
    v2 reader can therefore turn a partial run complete, and the alert of a callback is still
    attributed to the enclosing located call by containment (not fixed). With a filter rule that
    would let a proof about the outer call filter the callback's alert. So the key is accepted
    only on a config that can filter nothing: an empty adjudication block (no rule G1, G3, G4,
    G5, G8 or G9, no partial-run scope, no ledger) and no Bandit (G2's second source). Called
    when a profile is loaded and again before the reader runs. Absent key: nothing is checked.
    """
    if "javascript_locator" not in config:
        return
    locator = config["javascript_locator"]
    if not isinstance(locator, str) or locator not in JAVASCRIPT_LOCATORS:
        raise ProfileError(f"Unknown JavaScript locator: {locator!r}")
    if config.get("language") != "javascript":
        raise ProfileError("A JavaScript locator is defined for JavaScript configs only")
    adjudication = config.get("adjudication", {})
    if not isinstance(adjudication, Mapping) or adjudication:
        keys = sorted(adjudication) if isinstance(adjudication, Mapping) else adjudication
        raise ProfileError(
            f"JavaScript locator {locator} is refused with a rule that can filter: the config's "
            f"adjudication names {keys!r}; callback attribution is not fixed (CF-10)"
        )
    scanners = list(config.get("scanners", ()))
    if "bandit" in config or not set(scanners) <= JAVASCRIPT_LOCATOR_SCANNERS:
        raise ProfileError(
            f"JavaScript locator {locator} runs only with Semgrep, ESLint and CodeQL; the config "
            f"runs {sorted(scanners)} (Bandit configured: {'bandit' in config})"
        )


def _priority_query_pack(config: dict[str, Any], files: dict[str, bytes]) -> None:
    """Check the repository query pack a priority config may run instead of the standard pack.

    `codeql_query_pack` (command-injection-js-v0.1) names a pack under rules/codeql/. Its manifest,
    its lock, every file `codeql_pack_files` lists and every configured query are pinned files of
    the profile, and `codeql_query_rules` gives each query the rule ID it reports. The pack's own
    name and version (`codeql_query_pack_id`) must be those its manifest states: rule claims are
    matched on them.
    """
    pack = config.get("codeql_query_pack")
    if pack is None:
        if "codeql_query_rules" in config or "codeql_query_pack_id" in config:
            raise ProfileError("Query rules are given only with the profile's own query pack")
        return
    if not isinstance(pack, str) or not pack.startswith("rules/codeql/"):
        raise ProfileError("A priority query pack lives under rules/codeql/")
    for name in ("qlpack.yml", "codeql-pack.lock.yml", *config.get("codeql_pack_files", [])):
        _pinned(files, f"{pack}/{name}")
    for query, sha256 in config["codeql_query_sha256"].items():
        if _sha256(_pinned(files, f"{pack}/{query}")) != sha256:
            raise ProfileError(f"Query {query} differs from its pin")
    rules = config.get("codeql_query_rules")
    if not isinstance(rules, dict) or set(rules) != set(config["codeql_queries"]):
        raise ProfileError("Every query of the profile's own pack needs a rule ID")
    if any(not isinstance(rule, str) or not rule for rule in rules.values()):
        raise ProfileError("A query of the profile's own pack names no rule ID")
    stated = {
        key.strip(): value.strip()
        for key, _, value in (
            line.partition(":")
            for line in files[f"{pack}/qlpack.yml"].decode("utf-8").splitlines()
            if not line.startswith((" ", "#"))
        )
    }
    if config.get("codeql_query_pack_id") != f"{stated.get('name')}@{stated.get('version')}":
        raise ProfileError("The query pack's name and version differ from its manifest")


def check_review_list_language(listing: str, language: object) -> None:
    """Refuse a review list on a config of a language it is not defined for."""
    expected = REVIEW_LIST_LANGUAGE_OF.get(listing)
    if expected is None or language != expected:
        raise ProfileError(f"Review list {listing!r} is defined for {expected} configs only")


def load_profile(root: Path, manifest: str) -> ScanProfile:
    """Verify every pinned file under `root`, then return the parsed profile."""
    root = root.resolve()
    try:
        manifest_bytes, raw, files = _verified(root, manifest)

        def pinned(relative: str) -> bytes:
            return _pinned(files, relative)

        configs = {
            language: json.loads(pinned(entry["config"]))
            for language, entry in raw["languages"].items()
        }
        for config in configs.values():
            for rule in config["semgrep_rules"]:
                # Rules are staged from pinned local bytes; a scan never fetches a rule.
                pinned(rule["path"])
                if raw["files"][rule["path"]] != rule["sha256"]:
                    raise ProfileError(f"Config and profile pin {rule['path']} differently")
                if not isinstance(raw["semgrep_rule_ids"].get(rule["path"]), str):
                    raise ProfileError(f"Profile names no rule ID for {rule['path']}")
            for tool in SCREENING_TOOLS:
                if (tool in config) != (tool in config.get("scanners", ())):
                    raise ProfileError(f"Config must both list and configure {tool}")
                if tool not in config:
                    continue
                entry = config[tool]
                if not entry["version"] or not entry["rules"]:
                    raise ProfileError(f"Config names no version or rules for {tool}")
                if tool == "bandit" and entry.get("report", bandit_report.SARIF) not in (
                    bandit_report.REPORTS
                ):
                    raise ProfileError(f"Unknown Bandit report: {entry.get('report')!r}")
                # The tool's configuration, and for ESLint the lockfile its plugins come from.
                for name in ("config", "lockfile") if tool == "eslint" else ("config",):
                    pinned(entry[name]["path"])
                    if raw["files"][entry[name]["path"]] != entry[name]["sha256"]:
                        raise ProfileError(
                            f"Config and profile pin {entry[name]['path']} differently"
                        )
            adjudication = config.get("adjudication", {})
            packs = [
                adjudication[key]
                for key in ("codeql_evidence", "codeql_construction_evidence")
                if adjudication.get(key) is not None
            ]
            if len(packs) > 1:
                raise ProfileError("A language config names two CodeQL evidence packs")
            for evidence in packs:
                # The evidence pack's library and lock decide what its queries mean.
                pack = evidence["query_pack"]
                for name in evidence["pack_files"]:
                    pinned(f"{pack}/{name}")
                for query, sha256 in evidence["query_sha256"].items():
                    if _sha256(pinned(f"{pack}/{query}")) != sha256:
                        raise ProfileError(f"Config and profile pin {query} differently")
                if set(evidence["queries"]) != set(evidence["query_sha256"]):
                    raise ProfileError("Evidence queries and their hashes differ")
            partial_runs = config.get("adjudication", {}).get("partial_runs")
            if partial_runs is not None and partial_runs != "per-candidate-v1":
                raise ProfileError(f"Unknown partial-run scope: {partial_runs!r}")
            reasons = config.get("adjudication", {}).get("reasons")
            if reasons is not None:
                # Per-reason adjudication (command-injection-v0.7): G8 reads Semgrep's argv
                # rules from the evidence file, so the file must name both of them.
                if reasons not in REASON_MODES:
                    raise ProfileError(f"Unknown adjudication mode: {reasons!r}")
                evidence = config.get("adjudication", {}).get("semgrep_evidence") or {}
                if not all(
                    isinstance(evidence.get(key), str)
                    for key in ("argv_element_rule", "argv_constant_rule")
                ):
                    raise ProfileError("Per-reason adjudication needs Semgrep's argv rules")
            origin = config.get("adjudication", {}).get("constant_origin")
            if origin is not None:
                # Rule G9 (command-injection-v0.8): the project's constant-origin proof counts
                # only with a second engine's confirmation, recorded in the per-reason ledger.
                if reasons not in REASON_MODES or config.get("language") != "python":
                    raise ProfileError(
                        "The constant-origin proof needs per-reason adjudication of Python"
                    )
                if origin.get("proof") not in ORIGIN_PROOFS:
                    raise ProfileError(f"Unknown constant-origin proof: {origin.get('proof')!r}")
                second = origin.get("second_source") or {}
                timeout = second.get("timeout_seconds")
                if (
                    second.get("tool") not in SECOND_SOURCES
                    or not isinstance(second.get("version"), str)
                    or not isinstance(timeout, int)
                    or isinstance(timeout, bool)
                    or timeout <= 0
                ):
                    raise ProfileError("The constant-origin proof needs a pinned second source")
                script = second["script"]
                pinned(script["path"])
                if raw["files"][script["path"]] != script["sha256"]:
                    raise ProfileError(f"Config and profile pin {script['path']} differently")
            _assumption_record_key(config)
            _constant_scope_key(config, reasons=reasons, origin=origin)
            selection = config.get("semgrep_target_selection")
            if selection is not None and selection not in TARGET_SELECTIONS:
                raise ProfileError(f"Unknown Semgrep target selection: {selection}")
            _check_sarif_reader(config)
            _priority_query_pack(config, files)
            listing = config.get("review_list")
            if listing is not None:
                # The evidence-backed review list (command-injection-js-v0.1).
                if listing not in REVIEW_LISTS:
                    raise ProfileError(f"Unknown review list: {listing!r}")
                check_review_list_language(listing, config.get("language"))
            scope = config.get("review_scope")
            if scope is not None:
                # Units of test code leave the review list after adjudication
                # (command-injection-v0.9). The scopes' file-name patterns are Python's; their
                # folder pattern (`test`, `tests`, `testing`) is all a JavaScript config gets
                # (command-injection-v0.11).
                if scope not in REVIEW_SCOPES:
                    raise ProfileError(f"Unknown review scope: {scope!r}")
                if config.get("language") not in REVIEW_SCOPE_LANGUAGES:
                    raise ProfileError(
                        "A review scope is defined for Python and JavaScript configs only"
                    )
            if "python_locator" in config:
                locator = config["python_locator"]
                if not isinstance(locator, str) or locator not in PYTHON_LOCATORS:
                    raise ProfileError(f"Unknown Python locator: {locator!r}")
                if config.get("language") != "python":
                    raise ProfileError("A Python locator is defined for Python configs only")
            check_javascript_locator(config)
            semgrep_evidence = config.get("adjudication", {}).get("semgrep_evidence")
            if semgrep_evidence is not None:
                rules = semgrep_evidence["rules"]
                pinned(rules["path"])
                if raw["files"][rules["path"]] != rules["sha256"]:
                    raise ProfileError(f"Config and profile pin {rules['path']} differently")
        locators: dict[str, Path] = {}
        for language, entry in raw["languages"].items():
            if "sink_locator" in entry:
                pinned(entry["sink_locator"])
                locators[language] = root / entry["sink_locator"]
        policy = raw["policy"]
        return ScanProfile(
            profile_id=raw["profile_id"],
            manifest_sha256=_sha256(manifest_bytes),
            root=root,
            configs=configs,
            semgrep_rule_ids=dict(raw["semgrep_rule_ids"]),
            sink_locators=locators,
            policy=json.loads(pinned(policy["compiled"])),
            policy_sha256=_sha256(pinned(policy["source"])),
            specification_sha256=_sha256(pinned(raw["specification"])),
            rule_claims=json.loads(pinned(raw["rule_claims"])),
            rule_claims_sha256=_sha256(pinned(raw["rule_claims"])),
        )
    except (KeyError, TypeError, AttributeError, json.JSONDecodeError) as exc:
        raise ProfileError(f"Malformed scan profile: {exc!r}") from exc
