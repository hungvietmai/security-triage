"""Run pinned scanners and assess their findings for one source language."""

import dataclasses
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from app.core.config import Settings
from app.scanners import bandit, eslint
from app.scanners.acquisition import load_source_texts
from app.scanners.joern import JOERN_STEP, run_joern_confirm
from app.scanners.pipeline import PipelineResult
from app.scanners.process import InvokeCallable, ProcessRecord
from app.scanners.profile import EvidenceProfile, ScanProfile, check_javascript_locator
from app.scanners.provenance import digest
from app.scanners.sarif import unanalysed_files
from app.scanners.sarif_reader import reader_kwargs
from app.scanners.sarif_reader import unanalysed_files as read_unanalysed_files
from app.scanners.semgrep import run_sink_locator
from app.triage.adjudicate import (
    adjudicate,
    codeql_evidence_index,
    constant_evidence_index,
    construction_evidence_index,
    semgrep_evidence_index,
)
from app.triage.argv_proof import argv_evidence_index, constant_argv_proofs
from app.triage.assess import assert_finding_conservation, assess_units, verified_definitions
from app.triage.const_origin import constant_origin_proofs
from app.triage.constant_scope import rescope
from app.triage.evidence_record import attach_records
from app.triage.policy import validate_policy
from app.triage.reconcile import (
    RECONCILIATION_VERSION,
    ReconciledUnit,
    normalized_path,
    reconcile_findings,
)
from app.triage.safety_evidence import (
    EVIDENCE_LOCATOR_VERSION,
    EVIDENCE_UNIT_VERSION,
    assess_with_evidence,
)
from app.triage.sinks_javascript import read_javascript_sink_output
from app.triage.sinks_javascript_v2 import read_javascript_sink_output_v2
from app.triage.sinks_python import locate_python_sinks
from app.triage.sinks_python_v2 import PYTHON_LOCATOR_V2, locate_python_sinks_v2
from app.triage.sinks_python_v3 import PYTHON_LOCATOR_V3, locate_python_sinks_v3
from app.triage.types import SinkRecord
from app.workflows.scans.results import LanguageResult

RunPipeline = Callable[..., PipelineResult]
# Screening tools a language config may add, with the name of their staged configuration.
SCREENING_CONFIGS = {"bandit": bandit.STAGED_CONFIG, "eslint": eslint.STAGED_CONFIG}


class _PythonLocatorV3Record(ProcessRecord):
    unparsed_files: list[str]


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _locate_sinks(
    language: str,
    profile: ScanProfile,
    source: Path,
    output: Path,
    sources: dict[str, str],
    config: dict[str, Any],
    invoke_fn: InvokeCallable,
) -> tuple[list[SinkRecord], ProcessRecord, list[str] | None]:
    """Located calls, the locator's step record, and the files it could not read (None: unknown)."""
    if language == "python":
        use_v3 = config.get("python_locator") == PYTHON_LOCATOR_V3
        locator = (
            locate_python_sinks_v2
            if config.get("python_locator") == PYTHON_LOCATOR_V2
            else locate_python_sinks
        )
        if use_v3:
            locator = locate_python_sinks_v3
        sinks: list[SinkRecord] = []
        unparsed: list[str] = []
        for path in sorted(sources):
            try:
                sinks.extend(locator(path, sources[path]))
            except (SyntaxError, ValueError, RecursionError):
                # Python 2 code or a deliberately broken file: the standard-library parser
                # rejects it, so no call is located there. Its alerts stay unmatched, and the
                # run counts as partial so that nothing is filtered on an incomplete picture.
                unparsed.append(path)
        if unparsed:
            step: ProcessRecord = {
                "status": "partial",
                "raw_findings": len(sinks),
                "error": f"{len(unparsed)} Python file(s) could not be parsed; no call located "
                "there",
            }
        else:
            step = {"status": "completed", "raw_findings": len(sinks)}
        if use_v3:
            v3_step: _PythonLocatorV3Record = {**step, "unparsed_files": sorted(unparsed)}
            return sinks, v3_step, unparsed
        return sinks, step, unparsed
    record, text = run_sink_locator(
        binary="semgrep",
        source=source,
        output=output,
        rule=profile.sink_locators[language],
        jobs=config["jobs"],
        timeout_seconds=config["timeout_seconds"],
        invoke_fn=invoke_fn,
    )
    reader = read_javascript_sink_output
    if "javascript_locator" in config:
        # Opt-in (command-injection-js-min-v0.2): the v2 reader. Checked again here, not only when
        # the profile was loaded, because a config can be rebuilt after loading (CF-10).
        check_javascript_locator(config)
        reader = read_javascript_sink_output_v2
    sinks, unreadable = reader(text, sources)
    if unreadable and record["status"] == "completed":
        # A located call the reader cannot take apart (a regular expression with a quote in a
        # callback, for one) used to fail the whole scan. Its alerts now stay unmatched and the
        # run counts as partial, so nothing is filtered on an incomplete picture.
        return (
            sinks,
            {
                **record,
                "status": "partial",
                "raw_findings": len(sinks),
                "error": f"{len(unreadable)} located JavaScript call(s) could not be read as a "
                "call expression; no call located there",
            },
            None,
        )
    named: list[str] | None = [] if record["status"] == "completed" else None
    return sinks, {**record, "raw_findings": len(sinks)}, named


# partial_runs value of a language config's adjudication block: G2 may act on a partial run's
# candidates in files every tool analysed (app.triage.adjudicate, profile command-injection-v0.6).
PER_CANDIDATE = "per-candidate-v1"
# reasons value of a language config's adjudication block: every alert of a candidate is a reason
# with its own status, and rule G8 may refute pattern claims (profile command-injection-v0.7).
PER_REASON = "per-reason-v1"


def _unanalysed(
    result: PipelineResult,
    scanners: list[str],
    output: Path,
    unparsed: list[str] | None,
    reader: str | None = None,
) -> frozenset[str] | None:
    """Every file a detection scanner or the sink locator did not analyse; None when unknown.

    A failed step, or a partial step whose SARIF log names no file, gives None: the adjudicator
    then keeps every candidate. The evidence passes are not read here; the rules that use them
    (G1, G3) never act on a partial run.
    """
    files: set[str] = set()
    for name in scanners:
        step = result.steps.get(name)
        status = step["status"] if step is not None else None
        if status == "completed":
            continue
        log = output / f"{name}.sarif"
        named = unanalysed_files(log.read_bytes()) if status == "partial" and log.is_file() else []
        if reader is not None and status == "partial" and log.is_file():
            # The config names a reader (`sarif_reader`): the files are that reader's.
            named = read_unanalysed_files(log.read_bytes(), reader=reader)
        if not named:
            return None
        files.update(named)
    if result.steps["sink-locator"]["status"] != "completed":
        if not unparsed:
            return None
        files.update(unparsed)
    return frozenset(files)


def _codeql_evidence(config: dict[str, Any], result: PipelineResult) -> dict[str, Any] | None:
    """What the adjudication step's evidence queries reported, for `adjudicate`."""
    spec = config.get("adjudication", {}).get("codeql_evidence")
    if spec is None:
        return None
    step = result.steps.get("codeql-evidence")
    return {
        "tool": "codeql-safety-evidence",
        "tool_version": f"CodeQL {config['codeql_version']}, evidence pack {spec['version']}",
        "status": step["status"] if step else "not_run",
        "baseline_rules": spec["baseline_rules"],
        "evidence_rule": spec["evidence_rule"],
        "query_sha256": spec["query_sha256"],
        "locations": codeql_evidence_index(
            [f for f in result.evidence_findings if f["tool"] == "codeql-evidence"],
            baseline_rule=spec["control_rule"],
            evidence_rule=spec["evidence_rule"],
        ),
    }


def _construction_evidence(config: dict[str, Any], result: PipelineResult) -> dict[str, Any] | None:
    """What the construction-evidence queries reported, for `adjudicate` (rule G5)."""
    spec = config.get("adjudication", {}).get("codeql_construction_evidence")
    if spec is None:
        return None
    step = result.steps.get("codeql-evidence")
    return {
        "tool": "codeql-construction-evidence",
        "tool_version": f"CodeQL {config['codeql_version']}, evidence pack {spec['version']}",
        "status": step["status"] if step else "not_run",
        "control_rule": spec["control_rule"],
        "evidence_rule": spec["evidence_rule"],
        "query_sha256": spec["query_sha256"],
        "locations": construction_evidence_index(
            [f for f in result.evidence_findings if f["tool"] == "codeql-evidence"],
            control_rule=spec["control_rule"],
            evidence_rule=spec["evidence_rule"],
        ),
    }


def _own_pack_definitions(
    config: dict[str, Any], language: str, observed: dict[str, str] | None
) -> list[dict[str, str]]:
    """Rule definitions of the queries a config runs from the profile's own pack.

    `codeql_query_pack` (command-injection-js-v0.1): the queries are files of the repository, so
    their rule IDs come from the config (`codeql_query_rules`) and their pack is the profile's
    (`codeql_query_pack_id`), not the installed standard pack. As for the standard pack, nothing
    is verified unless the bytes that ran are exactly the pinned ones.
    """
    expected = config["codeql_query_sha256"]
    if (observed or {}) != expected:
        return []
    return [
        {
            "tool": "codeql",
            "language": language,
            "rule_id": config["codeql_query_rules"][query],
            "tool_version": config["codeql_version"],
            "definition_sha256": sha256,
            "query_path": query,
            "query_pack": config["codeql_query_pack_id"],
        }
        for query, sha256 in expected.items()
    ]


def codeql_evidence_spec(config: dict[str, Any]) -> dict[str, Any] | None:
    """The evidence pack whose queries run on the scan's CodeQL database, if any.

    A language config has at most one: G1's refutation pack (`codeql_evidence`) or G5's
    construction pack (`codeql_construction_evidence`). Both run as the step "codeql-evidence";
    what their results mean is decided apart, by the rule each feeds.
    """
    adjudication = config.get("adjudication", {})
    refutation = adjudication.get("codeql_evidence")
    construction = adjudication.get("codeql_construction_evidence")
    if refutation is not None and construction is not None:
        raise ValueError("A language config names two CodeQL evidence packs")
    spec = refutation if refutation is not None else construction
    return spec if isinstance(spec, dict) else None


def _semgrep_evidence(config: dict[str, Any], result: PipelineResult) -> dict[str, Any] | None:
    """What Semgrep's dead-branch evidence rules reported, for `adjudicate`."""
    spec = config.get("adjudication", {}).get("semgrep_evidence")
    if spec is None or "baseline_rule" not in spec:
        return None
    step = result.steps.get("semgrep-evidence")
    found = [f for f in result.evidence_findings if f["tool"] == "semgrep-evidence"]
    return {
        "tool": "semgrep",
        "tool_version": f"Semgrep CE {config['semgrep_version']}, evidence rules {spec['version']}",
        "status": step["status"] if step else "not_run",
        "baseline_rule": spec["baseline_rule"],
        "evidence_rule": spec["evidence_rule"],
        "dead_code_rule": spec["dead_code_rule"],
        "rules_sha256": spec["rules"]["sha256"],
        "locations": semgrep_evidence_index(
            found,
            baseline_rule=spec["baseline_rule"],
            evidence_rule=spec["evidence_rule"],
            dead_code_rule=spec["dead_code_rule"],
        ),
    }


def _constant_evidence(config: dict[str, Any], result: PipelineResult) -> dict[str, Any] | None:
    """What Semgrep's constant-command evidence rule reported, for `adjudicate`."""
    spec = config.get("adjudication", {}).get("semgrep_evidence")
    if spec is None or "constant_rule" not in spec:
        return None
    step = result.steps.get("semgrep-evidence")
    found = [f for f in result.evidence_findings if f["tool"] == "semgrep-evidence"]
    return {
        "tool": "semgrep",
        "tool_version": f"Semgrep CE {config['semgrep_version']}, evidence rules {spec['version']}",
        "status": step["status"] if step else "not_run",
        "evidence_rule": spec["constant_rule"],
        "rules_sha256": spec["rules"]["sha256"],
        "locations": constant_evidence_index(found, rule=spec["constant_rule"]),
    }


def _argv_evidence(config: dict[str, Any], result: PipelineResult) -> dict[str, Any] | None:
    """What Semgrep's argv element rules reported, for `adjudicate` (rule G8)."""
    spec = config.get("adjudication", {}).get("semgrep_evidence")
    if spec is None or "argv_element_rule" not in spec:
        return None
    step = result.steps.get("semgrep-evidence")
    found = [f for f in result.evidence_findings if f["tool"] == "semgrep-evidence"]
    return {
        "tool": "semgrep",
        "tool_version": f"Semgrep CE {config['semgrep_version']}, evidence rules {spec['version']}",
        "status": step["status"] if step else "not_run",
        "element_rule": spec["argv_element_rule"],
        "constant_rule": spec["argv_constant_rule"],
        "rules_sha256": spec["rules"]["sha256"],
        "locations": argv_evidence_index(
            found,
            element_rule=spec["argv_element_rule"],
            constant_rule=spec["argv_constant_rule"],
        ),
    }


def _origin_evidence(
    config: dict[str, Any],
    proofs: dict[tuple[str, str, tuple[int, int, int, int]], dict[str, Any]],
    result: PipelineResult,
    *,
    profile: ScanProfile,
    source: Path,
    output: Path,
    invoke_fn: InvokeCallable,
) -> dict[str, Any]:
    """Joern's own reading of the calls the constant-origin proof holds for (rule G9).

    The step is recorded as `joern-confirm`. A failed step (Joern missing from the image, a script
    that differs from its pin, a timeout) confirms nothing, so every candidate is kept.
    """
    second = config["adjudication"]["constant_origin"]["second_source"]
    seeds = sorted(
        {
            (clean, corners[0], kind)
            for (path, kind, corners), proof in proofs.items()
            if proof.get("id") and (clean := normalized_path(path)) is not None
        }
    )
    record, confirmed = run_joern_confirm(
        source=source,
        output=output,
        repository_root=profile.root,
        spec=second,
        seeds=seeds,
        invoke_fn=invoke_fn,
    )
    result.steps[JOERN_STEP] = record
    return {
        "tool": "joern",
        "tool_version": f"Joern {second['version']}, {Path(second['script']['path']).parent.name}",
        "status": record["status"],
        "script_sha256": second["script"]["sha256"],
        "confirmed": confirmed,
    }


def _assess_pipeline(
    result: PipelineResult,
    language: str,
    *,
    profile: ScanProfile,
    source: Path,
    files: list[str],
    output: Path,
    invoke_fn: InvokeCallable,
) -> tuple[list[ReconciledUnit], list[dict[str, Any]]]:
    config = profile.configs[language]
    pack_version = config["codeql_bundle"][f"{language}_query_pack"]
    sources = load_source_texts(source, files, language)
    sinks, locator, unparsed = _locate_sinks(
        language, profile, source, output, sources, config, invoke_fn
    )
    result.steps["sink-locator"] = locator
    units = reconcile_findings(result.findings, sinks, sources)
    assert_finding_conservation(result.findings, units)
    staged: list[tuple[str | None, object]] = []
    for index, rule in enumerate(config["semgrep_rules"]):
        path = output / f"rule-{index}.yaml"
        rule_id = profile.semgrep_rule_ids[rule["path"]]
        staged.append((digest(path) if path.is_file() else None, {"rules": [{"id": rule_id}]}))
    screening = [
        {
            "tool": tool,
            "version": config[tool]["version"],
            "rules": config[tool]["rules"],
            "expected_sha256": config[tool]["config"]["sha256"],
            "observed_sha256": digest(output / name) if (output / name).is_file() else None,
        }
        for tool, name in SCREENING_CONFIGS.items()
        if tool in config
    ]
    own_pack = "codeql_query_pack" in config
    definitions = verified_definitions(
        language=language,
        semgrep_version=config["semgrep_version"],
        codeql_version=config["codeql_version"],
        semgrep_rules=config["semgrep_rules"],
        staged_rules=staged,
        # Queries of the profile's own pack are defined below, not by the standard pack's paths.
        expected_query_sha256={} if own_pack else config["codeql_query_sha256"],
        observed_query_sha256={} if own_pack else result.codeql_query_files,
        query_pack_version=pack_version,
        screening=screening,
    )
    if own_pack:
        definitions += _own_pack_definitions(config, language, result.codeql_query_files)
    assessments = assess_units(
        units,
        result.findings,
        sinks,
        sources,
        mapping=profile.rule_claims,
        definitions=definitions,
        policy=validate_policy(profile.policy),
        provenance={
            "policy_sha256": profile.policy_sha256,
            "spec_sha256": profile.specification_sha256,
            "rule_claims_version": profile.rule_claims["version"],
            "rule_claims_sha256": profile.rule_claims_sha256,
            "reconciler_version": RECONCILIATION_VERSION,
        },
    )
    # Group units of one call into a candidate, then filter only on specific evidence.
    complete = result.status == "completed" and locator["status"] == "completed"
    per_candidate = config.get("adjudication", {}).get("partial_runs") == PER_CANDIDATE
    per_reason = config.get("adjudication", {}).get("reasons") == PER_REASON
    # Rule G9: the constant-origin proof and, for the calls it holds for, Joern's confirmation.
    origin_proofs = (
        constant_origin_proofs(sinks, sources)
        if per_reason and "constant_origin" in config.get("adjudication", {})
        else None
    )
    origin_evidence = (
        _origin_evidence(
            config,
            origin_proofs,
            result,
            profile=profile,
            source=source,
            output=output,
            invoke_fn=invoke_fn,
        )
        if origin_proofs is not None
        else None
    )
    assessments = adjudicate(
        units,
        assessments,
        result.findings,
        complete=complete,
        per_candidate=per_candidate,
        unanalysed_files=(
            _unanalysed(result, config["scanners"], output, unparsed, config.get("sarif_reader"))
            if per_candidate and not complete
            else None
        ),
        codeql_evidence=_codeql_evidence(config, result),
        semgrep_evidence=_semgrep_evidence(config, result),
        constant_evidence=_constant_evidence(config, result),
        construction_evidence=_construction_evidence(config, result),
        per_reason=per_reason,
        argv_evidence=_argv_evidence(config, result) if per_reason else None,
        argv_proofs=constant_argv_proofs(sinks, sources) if per_reason else None,
        origin_evidence=origin_evidence,
        origin_proofs=origin_proofs,
    )
    adjudication = config.get("adjudication", {})
    if "constant_scope" in adjudication:
        # Opt-in (command-injection-py-v0.4): rules G2/G8 keep a filter only when the proof says
        # what runs (app.triage.constant_scope). Without the key this step does not run.
        assessments = rescope(
            assessments,
            scope=adjudication["constant_scope"],
            record=adjudication.get("assumption_record"),
        )
    if "assumption_record" in adjudication:
        # Opt-in: every decision stores its evidence record and state (app.triage.evidence_record).
        assessments = attach_records(assessments, record=adjudication["assumption_record"])
    return units, assessments


def scan_language(
    language: str,
    *,
    profile: ScanProfile,
    settings: Settings,
    source: Path,
    files: list[str],
    output: Path,
    snapshot_sha256: str,
    run_pipeline_fn: RunPipeline,
    invoke_fn: InvokeCallable,
) -> LanguageResult:
    """Preserve scanner output and assess only runs with usable results."""
    config = profile.configs[language]
    pack_version = config["codeql_bundle"][f"{language}_query_pack"]
    pack = settings.codeql_home / f"qlpacks/codeql/{language}-queries/{pack_version}"
    if "codeql_query_pack" in config:
        # The profile's own pinned pack (load_profile checked its bytes).
        pack = profile.root / config["codeql_query_pack"]
    evidence = codeql_evidence_spec(config)
    result = run_pipeline_fn(
        scanners=config["scanners"],
        language=language,
        source=source,
        output=output,
        snapshot_sha256=snapshot_sha256,
        repository_root=profile.root,
        semgrep_binary="semgrep",
        codeql_binary="codeql",
        semgrep_version=config["semgrep_version"],
        codeql_version=config["codeql_version"],
        semgrep_rules=config["semgrep_rules"],
        codeql_queries=config["codeql_queries"],
        codeql_query_sha256=config["codeql_query_sha256"],
        javascript_query_pack=pack if language == "javascript" else None,
        python_query_pack=pack if language == "python" else None,
        jobs=config["jobs"],
        timeout_seconds=config["timeout_seconds"],
        codeql_ram_mb=2048,
        max_workers=settings.scanner_workers,
        bandit=config.get("bandit"),
        eslint=config.get("eslint"),
        codeql_evidence=(
            {
                "query_pack": profile.root / evidence["query_pack"],
                "queries": evidence["queries"],
                "query_sha256": evidence["query_sha256"],
            }
            if evidence is not None
            else None
        ),
        semgrep_evidence=config.get("adjudication", {}).get("semgrep_evidence"),
        semgrep_target_selection=config.get("semgrep_target_selection"),
        invoke_fn=invoke_fn,
        **reader_kwargs(config),
    )
    versions = {"semgrep": config["semgrep_version"], "codeql": config["codeql_version"]}
    versions.update({tool: config[tool]["version"] for tool in SCREENING_CONFIGS if tool in config})
    if evidence is not None:
        versions["codeql-evidence"] = config["codeql_version"]
    if config.get("adjudication", {}).get("semgrep_evidence") is not None:
        versions["semgrep-evidence"] = config["semgrep_version"]
    units: list[ReconciledUnit] = []
    assessments: list[dict[str, Any]] = []
    if result.status != "failed":
        units, assessments = _assess_pipeline(
            result,
            language,
            profile=profile,
            source=source,
            files=files,
            output=output,
            invoke_fn=invoke_fn,
        )
        if result.status == "completed" and result.steps["sink-locator"]["status"] != "completed":
            result = dataclasses.replace(result, status="partial")
    _write_json(
        output / "run.json",
        {
            "language": language,
            "status": result.status,
            "steps": result.steps,
            "snapshot_sha256": snapshot_sha256,
            "profile_id": profile.profile_id,
            "profile_sha256": profile.manifest_sha256,
            "scanner_workers": settings.scanner_workers,
            "codeql_query_files": result.codeql_query_files,
            "raw_findings": len(result.findings),
            "unit_count": len(units),
        },
    )
    _write_json(output / "findings.json", result.findings)
    _write_json(output / "units.json", units)
    _write_json(output / "assessments.json", assessments)
    return LanguageResult(language, result, versions, units, assessments)


def scan_language_evidence(
    language: str,
    *,
    profile: EvidenceProfile,
    settings: Settings,
    source: Path,
    output: Path,
    snapshot_sha256: str,
    run_pipeline_fn: RunPipeline,
    invoke_fn: InvokeCallable,
) -> LanguageResult:
    """Run the baseline and evidence queries from the profile's pack, then rank the baseline."""
    config = profile.configs[language]
    result = run_pipeline_fn(
        scanners=config["scanners"],
        language=language,
        source=source,
        output=output,
        snapshot_sha256=snapshot_sha256,
        repository_root=profile.root,
        semgrep_binary="semgrep",
        codeql_binary="codeql",
        semgrep_version=config["semgrep_version"],
        codeql_version=config["codeql_version"],
        semgrep_rules=config["semgrep_rules"],
        codeql_queries=config["codeql_queries"],
        codeql_query_sha256=config["codeql_query_sha256"],
        javascript_query_pack=profile.query_pack if language == "javascript" else None,
        python_query_pack=profile.query_pack if language == "python" else None,
        jobs=config["jobs"],
        timeout_seconds=config["timeout_seconds"],
        codeql_ram_mb=2048,
        max_workers=settings.scanner_workers,
        invoke_fn=invoke_fn,
        **reader_kwargs(config),
    )
    units: list[ReconciledUnit] = []
    assessments: list[dict[str, Any]] = []
    # Ranking needs both queries' results; a partial run could show a kept alert as hidden.
    if result.status == "completed":
        units, assessments = assess_with_evidence(
            result.findings,
            snapshot_sha256=snapshot_sha256,
            baseline_rule=profile.baseline_rule,
            evidence_rule=profile.evidence_rule,
            provenance={
                "policy_id": profile.policy_id,
                "policy_version": profile.policy_version,
                "policy_sha256": profile.policy_sha256,
                "spec_sha256": profile.specification_sha256,
                # Rule claims belong to priority profiles; evidence profiles have none.
                "rule_claims_version": "not-applicable",
                "rule_claims_sha256": "",
                "reconciler_version": EVIDENCE_UNIT_VERSION,
            },
        )
    _write_json(
        output / "run.json",
        {
            "language": language,
            "status": result.status,
            "steps": result.steps,
            "snapshot_sha256": snapshot_sha256,
            "profile_id": profile.profile_id,
            "profile_sha256": profile.manifest_sha256,
            "scanner_workers": settings.scanner_workers,
            "codeql_query_files": result.codeql_query_files,
            "raw_findings": len(result.findings),
            "unit_count": len(units),
        },
    )
    _write_json(output / "findings.json", result.findings)
    _write_json(output / "units.json", units)
    _write_json(output / "assessments.json", assessments)
    return LanguageResult(
        language,
        result,
        {"codeql": config["codeql_version"]},
        units,
        assessments,
        unit_version=EVIDENCE_UNIT_VERSION,
        locator_version=EVIDENCE_LOCATOR_VERSION,
    )
