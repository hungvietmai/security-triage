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

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.scanners import bandit_report
from app.scanners.semgrep import TARGET_SELECTIONS


class ProfileError(ValueError):
    """The profile is malformed, incomplete, or a pinned file does not match its hash."""


# Review orders a composite profile may name (app.triage.review_order.EVIDENCE_ORDER).
REVIEW_ORDERS = frozenset({"evidence-order-v1"})
# Review scopes a detection member may declare for its units (app/triage/review_scope.py names the
# same ones; scanners may not import triage, tests/triage/test_review_scope.py keeps the two in
# step). A priority profile's Python config may name one too (command-injection-v0.9): it is then
# applied after adjudication (app/triage/scoped_review.py).
REVIEW_SCOPES = frozenset({"review-scope-v1"})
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


AnyProfile = ScanProfile | EvidenceProfile | DetectionProfile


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

    @property
    def configs(self) -> dict[str, dict[str, Any]]:
        """Language configs of the member that runs the scanners: the languages a scan covers."""
        return self.members[0][1].configs


LoadedProfile = AnyProfile | CompositeProfile
# How the members of a composite may share an analysis family (workflows/scans/families.py).
# Up to family-composition-v0.1 a family has one member. family-composition-v0.2 gives a family
# one member per language, so one family (CWE-22) can have a Python and a JavaScript member.
ONE_MEMBER_PER_FAMILY = "family-composition-v0.1"
ONE_MEMBER_PER_FAMILY_AND_LANGUAGE = "family-composition-v0.2"


def check_member_scopes(members: Sequence[tuple[str, AnyProfile]], composition: str) -> None:
    """Refuse members whose scopes overlap: two of one family, or of one family and language.

    A member's languages are those its manifest configures. Under a composition that allows a
    member per language, the error names the family, the language and both profiles.
    """
    if composition != ONE_MEMBER_PER_FAMILY_AND_LANGUAGE:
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


def check_member_target_selections(members: Sequence[tuple[str, AnyProfile]]) -> None:
    """Refuse a member whose declared Semgrep target selection differs from the first member's.

    The first member's pipeline writes its selection into the shared source before any tool runs,
    and a member's own Semgrep pass runs later on the same folder. A member that declares a
    selection applies it itself, so it reads the same files alone and in the composite; two
    different selections cannot both hold. A member that declares none reads whatever the folder
    holds (deviation D1 of artifacts/cwe89-repo-eval, kept for the profiles already measured).
    """
    if not members:
        return
    primary = members[0][1]
    for _, member in members[1:]:
        for language, config in member.configs.items():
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
DETECTION_UNIT_MERGES = ("sql-call-site-v1", "sql-call-site-v2", "sql-call-site-v3")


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
            members.append((family, member))
        composition = raw["composition"]
        if not isinstance(composition, str) or not composition:
            raise ProfileError("A composite profile names its composition version")
        check_member_scopes(members, composition)
        check_member_target_selections(members)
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


def _detection_query_pack(config: dict[str, Any], files: dict[str, bytes]) -> None:
    """Check the repository query pack a schema-1 detection config may use instead of the standard
    pack: its manifest, its lock and every configured query are pinned files of the profile."""
    pack = config.get("codeql_query_pack")
    if pack is None:
        return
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
            selection = config.get("semgrep_target_selection")
            if selection is not None and selection not in TARGET_SELECTIONS:
                raise ProfileError(f"Unknown Semgrep target selection: {selection}")
            scope = config.get("review_scope")
            if scope is not None:
                # Units of test code leave the review list after adjudication
                # (command-injection-v0.9). The scopes' file patterns are Python's.
                if scope not in REVIEW_SCOPES:
                    raise ProfileError(f"Unknown review scope: {scope!r}")
                if config.get("language") != "python":
                    raise ProfileError("A review scope is defined for Python configs only")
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
