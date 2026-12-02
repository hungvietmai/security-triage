"""The merge-and-adjudicate core as one entry point for a cell configuration.

`run_cell` takes a cell (`app.scanners.cells`), the snapshot's source and a pipeline function,
and produces the unit list with dispositions in the SAME files the present pipeline writes
(`run.json`, `findings.json`, `units.json`, `assessments.json`), plus two sidecar files:
`cell-run.json` and `contributions.json` (artifacts/post-h7-improvement/INTEGRATION/
OUTPUT-SCHEMA.md). The pipeline function is the product's own (`run_pipeline`: fresh tool
outputs) or `stored_pipeline` (stored tool outputs: no tool runs).

The core is the member's own entry point, called exactly as `task.scan_snapshot` and
`families.scan_language_families` call it:

    priority member          analysis.scan_language, then scope_step.scope_and_store
    detection member         detection.scan_language_detection, then the G6 ledger
    safety-evidence member   analysis.scan_language_evidence, then the reason ledger

Around it the cell layer adds, each only when the cell asks for it:

1. before the merge: alerts of a detection source that is switched off are removed;
2. after adjudication, before scope and list: the switches' veto (a rule family that is off or
   fail closed may not filter) and the shared safety policy with the cell's threat-model mode
   (`app.triage.safety_policy`, evidence from the cell's provider);
3. after scope: the unified ranked list, when the cell names it;
4. last: the merge-off view (one unit per alert).

For a cell that changes nothing (`cell.a2_equivalent`) steps 1 to 4 do not run: the member's
functions are the only ones that write the four files, so they are byte for byte the member's.

Nothing here is called by the scan task or the composite scan: a cell runs only through this
module, until an integration decision wires it in.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import shutil
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, cast

from app.core.config import Settings
from app.scanners.cells import (
    CODEQL_EVIDENCE,
    FAIL_CLOSED,
    MEMBER_EVIDENCE,
    MEMBER_LIST,
    NO_LIST,
    SEMGREP_EVIDENCE,
    TRUSTED_ENVIRONMENT,
    UNIFIED_POLICIES,
    CellConfig,
    canonical_rule,
    source_of,
)
from app.scanners.pipeline import PipelineResult, _status
from app.scanners.process import InvokeCallable, ProcessRecord
from app.scanners.profile import DetectionProfile, EvidenceProfile, ScanProfile
from app.scanners.sarif import Finding, sarif_findings
from app.scanners.sarif_reader import READER_V2
from app.triage.contribution import CellFacts, contribution_record, split_alerts
from app.triage.evidence_providers import EvidenceContext, EvidenceProvider, provider_for
from app.triage.reconcile import ReconciledUnit, normalized_path
from app.triage.safety_policy import (
    FILTER,
    KEPT,
    RULE_KEPT_CONDITIONAL,
    decide,
    rule_decision_of,
)
from app.triage.scoped_review import scope_review_list
from app.triage.unified_list import rank_units
from app.workflows.scans.analysis import RunPipeline, scan_language, scan_language_evidence
from app.workflows.scans.detection import scan_language_detection
from app.workflows.scans.families import FAMILIES, FAMILY_OF_PROFILE
from app.workflows.scans.policy_step import (
    all_texts,
    filtered_bucket,
    semgrep_threshold,
    source_reader,
)
from app.workflows.scans.policy_step import file_coverage as _coverage
from app.workflows.scans.policy_step import refuting_rules as _refuting_rules
from app.workflows.scans.policy_step import step_records as _step_records
from app.workflows.scans.reason_ledger import apply_path_evidence_reasons, apply_reason_ledger
from app.workflows.scans.results import LanguageResult
from app.workflows.scans.scope_step import scope_and_store

CELL_RUN_SCHEMA: Final = "cell-run-v0.3"
RULE_FAMILY_OFF: Final = "rule_family_off"
RULE_FAMILY_FAIL_CLOSED: Final = "rule_family_fail_closed"
# An alert of a switched-off detection source sat at the unit: the rules decided on less
# evidence than the member has, so their filter does not stand.
SOURCE_OFF_AT_UNIT: Final = "detection_source_off_at_unit"
# A detection tool is off as a whole and did not run: where it would have alerted is not
# known, so no filter of this run stands.
SOURCE_OFF_UNKNOWN: Final = "detection_source_off_alerts_unknown"
_LOCATOR_STEP: Final = "sink-locator"
_LOCATOR_PROCESS: Final = "sink-locator-javascript"
_LOCATOR_OUTPUT: Final = "sink-locator-v0.json"
# Step records the member's entry point adds itself; a stored run's copy is not handed back in.
_ADDED_BY_MEMBER: Final = frozenset({_LOCATOR_STEP, "joern-confirm", "sql-values"})
_DETECTION_TOOLS: Final = frozenset({"semgrep", "codeql", "bandit", "eslint"})


class CellRunError(ValueError):
    """The cell cannot be run as asked."""


@dataclass(frozen=True, slots=True)
class CellRun:
    cell: CellConfig
    result: LanguageResult
    cell_run: dict[str, Any]
    contributions: list[dict[str, Any]]


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def check_cell_family(cell: CellConfig, candidates: Mapping[str, str] | None = None) -> None:
    """Refuse a cell whose member is not a known member of the cell's analysis family.

    `candidates` maps the profile IDs of registered candidates to their family
    (`app.scanners.candidates`): a candidate member is not in `families.FAMILY_OF_PROFILE` until
    it is integrated.
    """
    if cell.family not in FAMILIES:
        raise CellRunError(f"Unknown analysis family: {cell.family!r}")
    known = {**FAMILY_OF_PROFILE, **(candidates or {})}
    family = known.get(cell.member.profile_id)
    if family != cell.family:
        raise CellRunError(
            f"Profile {cell.member.profile_id} is not a member of family {cell.family!r}"
        )
    if not isinstance(cell.member, FAMILIES[cell.family].profile_type):
        raise CellRunError(f"Family {cell.family} cannot assess {cell.member.profile_id}")


# ------------------------------------------------------------------- stored and filtered input


def stored_pipeline(
    stored: Path, config: Mapping[str, Any], removed: list[Finding] | None = None
) -> RunPipeline:
    """A pipeline function that returns a stored member run as `config` would see it.

    `stored` holds what a priority member wrote: `run.json`, `findings.json` and the SARIF logs
    of its evidence steps. An evidence step the config no longer names did not run, so its step
    record and its results are left out, as `pipeline.run_pipeline` would. No tool runs.
    The stored alerts of a tool the config no longer lists are appended to `removed`.
    """
    run = json.loads((stored / "run.json").read_text(encoding="utf-8"))
    findings = json.loads((stored / "findings.json").read_text(encoding="utf-8"))
    adjudication = config.get("adjudication") or {}
    steps = {
        name: copy.deepcopy(step)
        for name, step in run["steps"].items()
        if name not in _ADDED_BY_MEMBER
    }
    if (
        adjudication.get("codeql_evidence") is None
        and adjudication.get("codeql_construction_evidence") is None
    ):
        steps.pop(CODEQL_EVIDENCE, None)
    if adjudication.get("semgrep_evidence") is None:
        steps.pop(SEMGREP_EVIDENCE, None)
    snapshot = run["snapshot_sha256"]

    def pipeline(**kwargs: Any) -> PipelineResult:
        scanners = kwargs["scanners"]
        # A detection tool the config no longer lists did not run: none of its steps is there.
        kept = {
            name: copy.deepcopy(step)
            for name, step in steps.items()
            if name.removesuffix("-version").removesuffix("-create") not in _DETECTION_TOOLS
            or name.removesuffix("-version").removesuffix("-create") in scanners
        }
        if removed is not None:
            removed.extend(
                copy.deepcopy(finding) for finding in findings if finding["tool"] not in scanners
            )
        evidence: list[Finding] = []
        for name in (SEMGREP_EVIDENCE, CODEQL_EVIDENCE):
            log = stored / f"{name}.sarif"
            if name in kept and log.is_file():
                found, _ = sarif_findings(log, name, snapshot)
                evidence.extend(found)
        return PipelineResult(
            status=_status(scanners, kept),
            steps=kept,
            findings=[
                copy.deepcopy(finding) for finding in findings if finding["tool"] in scanners
            ],
            codeql_query_files=copy.deepcopy(run.get("codeql_query_files")),
            codeql_pack_manifest=None,
            evidence_findings=evidence,
        )

    return pipeline


def stored_invoke(stored: Path) -> InvokeCallable:
    """An invoke function for a replay: it answers the JavaScript sink locator from the stored
    locator output and refuses every other command, so a replay can run no tool."""
    run = json.loads((stored / "run.json").read_text(encoding="utf-8"))

    def invoke(
        argv: Sequence[str | Path],
        cwd: Path,
        output: Path,
        name: str,
        timeout: float,
        env: Mapping[str, str] | None = None,
        /,
    ) -> ProcessRecord:
        step = run["steps"].get(_LOCATOR_STEP)
        if name != _LOCATOR_PROCESS or step is None or not (stored / _LOCATOR_OUTPUT).is_file():
            raise RuntimeError(f"A replay of stored outputs runs no tool: {name}")
        target = output / _LOCATOR_OUTPUT
        if target.resolve() != (stored / _LOCATOR_OUTPUT).resolve():
            shutil.copyfile(stored / _LOCATOR_OUTPUT, target)
        # The member adds `raw_findings`, and `error` with status partial when a located call
        # cannot be read; the process itself had completed.
        record = {k: v for k, v in step.items() if k not in ("raw_findings", "error")}
        if record.get("status") == "partial":
            record["status"] = "completed"
        return cast(ProcessRecord, record)

    return invoke


def without_disabled_sources(
    inner: RunPipeline, cell: CellConfig, removed: list[Finding] | None = None
) -> RunPipeline:
    """`inner`, its alerts of switched-off detection sources removed before anything is merged.

    The removed alerts are appended to `removed`, so that the run accounts for every alert
    of every tool (`source disabled`) and no rule filters where one of them sat.
    """
    disabled = cell.disabled_sources
    if not disabled:
        return inner

    def dropped(finding: Finding) -> bool:
        rule_id = str(finding.get("rule_id") or "")
        return any(
            source.tool == finding["tool"]
            and (not source.rules or canonical_rule(rule_id, source.rules) is not None)
            for source in disabled
        )

    def pipeline(**kwargs: Any) -> PipelineResult:
        result = inner(**kwargs)
        if removed is not None:
            removed.extend(finding for finding in result.findings if dropped(finding))
        return dataclasses.replace(
            result, findings=[finding for finding in result.findings if not dropped(finding)]
        )

    return pipeline


# ---------------------------------------------------------------- decisions of the cell layer


def _needed_steps(cell: CellConfig, rules: Sequence[str]) -> list[str]:
    """The steps and detection sources the given rule families read, with the call locator."""
    needed: list[str] = []
    for spec in cell.components.rules:
        if spec.id in rules:
            for step in spec.steps:
                needed.append(CODEQL_EVIDENCE if step == MEMBER_EVIDENCE else step)
            needed.extend(spec.sources)
    if isinstance(cell.member, ScanProfile):
        needed.append(_LOCATOR_STEP)
    return list(dict.fromkeys(needed))


def _removed_at(unit: Mapping[str, Any], removed: Sequence[Finding]) -> list[str]:
    """The alerts of switched-off sources that sat at the unit's place, or name no place."""
    path = normalized_path(unit.get("path"))
    span: Mapping[str, Any] = unit.get("sink_span") or unit.get("reported_region") or {}
    first = span.get("startLine")
    last = span.get("endLine") or first
    hits: list[str] = []
    for finding in removed:
        region: Mapping[str, Any] = finding.get("reported_region") or {}
        start = region.get("startLine")
        other = normalized_path(finding.get("reported_path"))
        if other is None or not isinstance(start, int):
            # An alert without a place may be about any unit of the run.
            hits.append(str(finding["raw_id"]))
            continue
        end = region.get("endLine") or start
        if (
            path == other
            and isinstance(first, int)
            and isinstance(last, int)
            and isinstance(end, int)
            and first <= end
            and start <= last
        ):
            hits.append(str(finding["raw_id"]))
    return hits


def apply_cell_decisions(
    result: LanguageResult,
    cell: CellConfig,
    *,
    folder: Path,
    source: Path | None = None,
    files: Sequence[str] = (),
    read_all: Callable[[], Mapping[str, str]] | None = None,
    read_text: Callable[[str], str | None] | None = None,
    provider: EvidenceProvider | None = None,
    confirmed: Callable[[Mapping[str, Any]], bool] | None = None,
    removed: Sequence[Finding] = (),
    unknown_sources: Sequence[str] = (),
) -> LanguageResult:
    """The run after the switches' veto and the safety policy; the same object when neither acts.

    A unit the member's rules filtered goes back under review when a rule that refuted one of
    its reasons is off or fail closed in this cell, or when an alert of a switched-off detection
    source (`removed`) sat at the unit (`cell_switch`: a switch never lets a rule filter on less
    evidence than the member has; `unknown_sources` names the tools that are off and did not
    run, whose alerts are not known: then no filter stands), or when the safety policy
    does not let the filter stand (`cell_policy`). The member's `adjudication` record is never
    changed. `confirmed` is the optional knowledge of confirmed flaw sites; replays leave it out.
    `source` (the snapshot's folder) or `read_text` lets the evidence provider re-read the code
    a stored proof is about; without either, what a proof did not record is not credited.
    """
    silenced = cell.silenced_rules
    if not silenced and cell.safety_policy is None and not removed and not unknown_sources:
        return result
    states = {switch.id: switch for switch in cell.switches if switch.component == "rule_family"}
    declared = {a.id: a.basis for a in cell.threat_model.assumptions}
    if cell.threat_model.mode != TRUSTED_ENVIRONMENT:
        declared = {}
    derivation = provider or provider_for(cell.family, cell.language)
    reader = read_text or source_reader(source, cell.language)
    everything = read_all or all_texts(source, files, cell.language)
    explain = getattr(derivation, "explain_kept", None) if cell.safety_policy else None
    by_unit = {unit["unit_id"]: unit for unit in result.units}
    assessments: list[dict[str, Any]] = []
    changed = False
    for assessment in result.assessments:
        if rule_decision_of(assessment) != FILTER:
            shown = None
            if explain is not None:
                kept_unit: Mapping[str, Any] = by_unit.get(assessment["unit_id"]) or {}
                shown = explain(
                    assessment,
                    EvidenceContext(unit=kept_unit, read_text=reader, read_all=everything),
                )
            if shown is None:
                assessments.append(assessment)
                continue
            # The rules kept the unit; the provider shows under which assumptions it would be
            # safe. Nothing is filtered: the disposition is the member's.
            verdict = decide(
                shown,
                mode=cell.threat_model.mode,
                declared=declared,
                analysis_assumptions=cell.threat_model.analysis_assumptions,
            )
            if verdict.code != RULE_KEPT_CONDITIONAL:
                assessments.append(assessment)
                continue
            assessments.append(
                {
                    **assessment,
                    "cell_policy": {
                        **verdict.record(steps={}, derivation=derivation.name),
                        "file_coverage": {},
                        "previous_disposition": assessment.get("disposition", "review"),
                    },
                }
            )
            changed = True
            continue
        item = dict(assessment)
        hit = sorted(_refuting_rules(assessment) & silenced)
        if hit:
            item["disposition"] = "review"
            item["cell_switch"] = {
                "decision": KEPT,
                "code": (
                    RULE_FAMILY_FAIL_CLOSED
                    if any(states[rule].state == FAIL_CLOSED for rule in hit)
                    else RULE_FAMILY_OFF
                ),
                "rules": hit,
                "mechanism": states[hit[0]].mechanism,
                "previous_disposition": "filtered",
            }
            changed = True
        elif unknown_sources:
            item["disposition"] = "review"
            item["cell_switch"] = {
                "decision": KEPT,
                "code": SOURCE_OFF_UNKNOWN,
                "rules": sorted(_refuting_rules(assessment)),
                "sources": sorted(unknown_sources),
                "mechanism": "veto",
                "previous_disposition": "filtered",
            }
            changed = True
        elif removed and (gone := _removed_at(by_unit.get(assessment["unit_id"]) or {}, removed)):
            item["disposition"] = "review"
            item["cell_switch"] = {
                "decision": KEPT,
                "code": SOURCE_OFF_AT_UNIT,
                "rules": sorted(_refuting_rules(assessment)),
                "removed_alerts": gone,
                "mechanism": "veto",
                "previous_disposition": "filtered",
            }
            changed = True
        elif cell.safety_policy is not None:
            unit: Mapping[str, Any] = by_unit.get(assessment["unit_id"]) or {}
            needed = _needed_steps(cell, sorted(_refuting_rules(assessment)))
            statuses = {
                name: str(_step_records(result).get(name, {}).get("status", "not_run"))
                for name in needed
            }
            analysed, coverage = _coverage(statuses, unit, result, folder, source)
            evidence = derivation.derive(
                assessment,
                steps=statuses,
                file_analysed=analysed,
                context=EvidenceContext(unit=unit, read_text=reader, read_all=everything),
            )
            if confirmed is not None and confirmed(unit):
                evidence = dataclasses.replace(evidence, confirmed_flaw_site=True)
            decision = decide(
                evidence,
                mode=cell.threat_model.mode,
                declared=declared,
                analysis_assumptions=cell.threat_model.analysis_assumptions,
            )
            item["cell_policy"] = {
                **decision.record(steps=statuses, derivation=derivation.name),
                "file_coverage": coverage,
                "previous_disposition": "filtered",
            }
            if decision.decision == KEPT:
                item["disposition"] = "review"
            changed = True
        assessments.append(item)
    if not changed:
        return result
    return dataclasses.replace(result, assessments=assessments)


# ----------------------------------------------------------------------------- the entry point


def _facts(cell: CellConfig, derivation: str | None) -> CellFacts:
    def lookup(tool: str, rule_id: str) -> Mapping[str, Any] | None:
        source = source_of(cell, tool, rule_id)
        if source is None:
            return None
        return {"id": source.id, "rule_set": source.rule_set, "level": source.level}

    return CellFacts(
        cell_id=cell.cell_id,
        cell_sha256=cell.manifest_sha256,
        family=cell.family,
        language=cell.language,
        list_policy=cell.list_policy,
        threat_mode=cell.threat_model.mode,
        safety_policy=cell.safety_policy,
        review_scope=cell.components.review_scope if cell.review_scope else None,
        arm=cell.arm,
        merge=cell.merge,
        derivation=derivation,
        source_of=lookup,
    )


def _switch_records(
    cell: CellConfig, removed: Sequence[Finding], unknown: Sequence[str]
) -> list[dict[str, Any]]:
    """The cell's switches; a detection source that is off says how many of its alerts were
    removed, and whether its tool ran at all (`ran: False`: its alerts do not exist)."""
    records: list[dict[str, Any]] = []
    for switch in cell.switches:
        record = switch.as_dict()
        if switch.component == "detection_source" and switch.state == "off":
            declared = next(s for s in cell.sources if s.id == switch.id)
            count = 0
            for finding in removed:
                owner = source_of(cell, finding["tool"], str(finding.get("rule_id") or ""))
                count += owner is not None and owner.id == declared.id
            # `ran: False`: the tool did not run, so no alert of it exists to be removed.
            record.update(removed_alerts=count, ran=declared.tool not in unknown)
        records.append(record)
    return records


def _counts(assessments: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    counts = {
        "units": len(assessments),
        "review": 0,
        "reference": 0,
        "filtered": 0,
        "out_of_scope": 0,
        "kept_by_policy": 0,
        "kept_by_switch": 0,
        # `filtered` split by what the filter rests on; never added up under one name.
        "filtered_on_evidence": 0,
        "filtered_under_declared_assumptions": 0,
        "filtered_under_recorded_rule_conditions": 0,
        "filtered_by_member_state_not_derived": 0,
    }
    for assessment in assessments:
        disposition = str(assessment.get("disposition", "review"))
        listing = (assessment.get("review_list") or {}).get("list")
        bucket = "reference" if disposition == "review" and listing == "reference" else disposition
        counts[bucket] = counts.get(bucket, 0) + 1
        policy = assessment.get("cell_policy") or {}
        counts["kept_by_policy"] += (
            policy.get("decision") == KEPT and policy.get("rule_decision") == FILTER
        )
        if disposition == "filtered":
            counts[filtered_bucket(policy.get("code"))] += 1
        counts["kept_by_switch"] += "cell_switch" in assessment
    return counts


def run_cell(
    cell: CellConfig,
    *,
    settings: Settings,
    source: Path,
    files: list[str],
    output: Path,
    snapshot_sha256: str,
    run_pipeline_fn: RunPipeline,
    invoke_fn: InvokeCallable,
    input_kind: str = "fresh",
    provider: EvidenceProvider | None = None,
    confirmed: Callable[[Mapping[str, Any]], bool] | None = None,
    candidates: Mapping[str, str] | None = None,
    removed: list[Finding] | None = None,
) -> CellRun:
    """Run one cell on one snapshot and write its folder (module docstring).

    `removed` is a list a stored pipeline already fills with the stored alerts of tools that
    are off (`stored_pipeline`); the alerts of switched-off sources are added to it.
    """
    check_cell_family(cell, candidates)
    member = cell.effective_member
    language = cell.language
    # A caller that hands in a list has put the stored alerts of the tools that are off into
    # it (`replay_cell`); otherwise the alerts of a tool that is off are not known.
    alerts_known = removed is not None
    removed = [] if removed is None else removed
    pipeline = without_disabled_sources(run_pipeline_fn, cell, removed)

    def unknown() -> list[str]:
        """Tools that are off as a whole and whose alerts this run does not know."""
        if alerts_known:
            return []
        seen = {finding["tool"] for finding in removed}
        return sorted(cell.off_tools - seen)

    if isinstance(member, ScanProfile):
        result = scan_language(
            language,
            profile=member,
            settings=settings,
            source=source,
            files=files,
            output=output,
            snapshot_sha256=snapshot_sha256,
            run_pipeline_fn=pipeline,
            invoke_fn=invoke_fn,
        )
        decided = apply_cell_decisions(
            result,
            cell,
            folder=output,
            source=source,
            files=files,
            provider=provider,
            confirmed=confirmed,
            removed=removed,
            unknown_sources=unknown(),
        )
        if decided is not result:
            _write_json(output / "assessments.json", decided.assessments)
        result = scope_and_store(decided, member, language=language, folder=output)
    elif isinstance(member, DetectionProfile):
        before = scan_language_detection(
            language,
            profile=member,
            family=cell.family,
            settings=settings,
            source=source,
            output=output,
            snapshot_sha256=snapshot_sha256,
            run_pipeline_fn=pipeline,
            invoke_fn=invoke_fn,
            files=files,
        )
        result = apply_path_evidence_reasons(before, member, language=language)
        decided = apply_cell_decisions(
            result,
            cell,
            folder=output,
            source=source,
            files=files,
            provider=provider,
            confirmed=confirmed,
            removed=removed,
            unknown_sources=unknown(),
        )
        if decided is not result:
            # A unit put back under review is scoped like every other unit under review.
            scope = member.configs[language].get("review_scope")
            decided = dataclasses.replace(
                decided,
                assessments=scope_review_list(decided.units, decided.assessments, scope=scope),
            )
        result = decided
        if result is not before:
            _write_json(output / "units.json", result.units)
            _write_json(output / "assessments.json", result.assessments)
    else:
        assert isinstance(member, EvidenceProfile)
        before = scan_language_evidence(
            language,
            profile=member,
            settings=settings,
            source=source,
            output=output,
            snapshot_sha256=snapshot_sha256,
            run_pipeline_fn=pipeline,
            invoke_fn=invoke_fn,
        )
        result = apply_reason_ledger(before, member, snapshot_sha256=snapshot_sha256)
        result = apply_cell_decisions(
            result,
            cell,
            folder=output,
            source=source,
            files=files,
            provider=provider,
            confirmed=confirmed,
            removed=removed,
            unknown_sources=unknown(),
        )
        if result is not before:
            _write_json(output / "units.json", result.units)
            _write_json(output / "assessments.json", result.assessments)
    return finish_cell(
        cell,
        result,
        output=output,
        source=source,
        files=files,
        removed=removed,
        unknown=unknown(),
        input_kind=input_kind,
        provider=provider,
    )


def finish_cell(
    cell: CellConfig,
    result: LanguageResult,
    *,
    output: Path,
    source: Path | None,
    files: Sequence[str] = (),
    removed: Sequence[Finding] = (),
    unknown: Sequence[str] = (),
    input_kind: str = "fresh",
    provider: EvidenceProvider | None = None,
    sidecar: Path | None = None,
) -> CellRun:
    """The cell's steps after adjudication, scope and the member's own lists: the cell's list
    policy, the merge-off view, the contribution records and the run record.

    `output` holds the member's files (rewritten only when a step changed them); the two
    sidecar files go to `sidecar`, by default the same folder.
    """
    member = cell.effective_member
    language = cell.language
    if (
        cell.list_policy == NO_LIST
        and not isinstance(member, ScanProfile)
        and any("review_list" in assessment for assessment in result.assessments)
    ):
        # A member whose list is not a config key: its entries are removed after it ran.
        result = dataclasses.replace(
            result,
            assessments=[
                {key: value for key, value in assessment.items() if key != "review_list"}
                for assessment in result.assessments
            ],
        )
        _write_json(output / "assessments.json", result.assessments)
    if cell.list_policy in UNIFIED_POLICIES and result.assessments:
        result = dataclasses.replace(
            result,
            assessments=rank_units(
                result.units,
                result.assessments,
                complete=result.pipeline.status == "completed",
                version=cell.list_policy,
            ),
        )
        _write_json(output / "assessments.json", result.assessments)
    if not cell.merge and result.units:
        units, assessments = split_alerts(result.units, result.assessments)
        result = dataclasses.replace(
            result, units=cast(list[ReconciledUnit], units), assessments=assessments
        )
        _write_json(output / "units.json", result.units)
        _write_json(output / "assessments.json", result.assessments)
    derivation = None
    if cell.safety_policy is not None:
        derivation = (provider or provider_for(cell.family, cell.language)).name
    facts = _facts(cell, derivation)
    by_raw_id = {finding["raw_id"]: finding for finding in result.pipeline.findings}
    by_unit = {assessment["unit_id"]: assessment for assessment in result.assessments}
    contributions: list[dict[str, Any]] = [
        dict(contribution_record(unit, by_unit[unit["unit_id"]], by_raw_id, facts))
        for unit in result.units
    ]
    # File coverage of EVERY unit, over every step of the run (the policy's own reading is
    # restricted to the steps the filtering rules read and stays in `cell_policy`).
    statuses = {
        name: str(step.get("status", "not_run")) for name, step in _step_records(result).items()
    }
    for record, unit in zip(contributions, result.units, strict=True):
        analysed, states = _coverage(statuses, unit, result, output, source)
        failed = any(status not in ("completed", "partial") for status in statuses.values())
        record["evidence"]["file_coverage"] = states
        record["evidence"]["file_complete"] = False if failed else (analysed if states else True)
        # A filter that rests on a declared assumption or a recorded rule condition is never
        # counted as filtered with evidence.
        bucket = filtered_bucket(record["threat_model"].get("code"))
        if bucket in (
            "filtered_under_declared_assumptions",
            "filtered_under_recorded_rule_conditions",
        ):
            for effect in record["effects"]:
                if effect["kind"] == "filtered_with_evidence":
                    effect["kind"] = bucket
    if not cell.a2_equivalent:
        # The same coverage on the assessments, which the scan stores and the API serves.
        covered = {record["unit_id"]: record["evidence"] for record in contributions}
        result = dataclasses.replace(
            result,
            assessments=[
                {
                    **assessment,
                    "cell_coverage": {
                        "file_coverage": covered[assessment["unit_id"]]["file_coverage"],
                        "file_complete": covered[assessment["unit_id"]]["file_complete"],
                    },
                }
                for assessment in result.assessments
            ],
        )
        _write_json(output / "assessments.json", result.assessments)
    cell_run = {
        "schema": CELL_RUN_SCHEMA,
        "cell_id": cell.cell_id,
        "cell_sha256": cell.manifest_sha256,
        "arm": cell.arm,
        "family": cell.family,
        "cwe": cell.cwe,
        "language": language,
        "member": {
            "profile_id": cell.member.profile_id,
            "manifest_sha256": cell.member.manifest_sha256,
        },
        "input": input_kind,
        "a2_equivalent": cell.a2_equivalent,
        "switches": _switch_records(cell, removed, unknown),
        "list_policy": cell.list_policy,
        "member_list": cell.components.review_list if cell.list_policy == MEMBER_LIST else None,
        "threat_model": {
            "mode": cell.threat_model.mode,
            "assumptions": [{"id": a.id, "basis": a.basis} for a in cell.threat_model.assumptions],
            "analysis_assumptions": (
                cell.threat_model.analysis_assumptions if cell.safety_policy is not None else None
            ),
        },
        "safety_policy": cell.safety_policy,
        "evidence_derivation": derivation,
        # How file coverage of a partial step is read (three states; unknown is never analysed).
        "coverage_reader": {
            "reader": READER_V2,
            "semgrep_timeout_threshold": {
                name: dict(zip(("value", "from"), semgrep_threshold(step), strict=True))
                for name, step in _step_records(result).items()
                if name in ("semgrep", SEMGREP_EVIDENCE)
            },
        },
        "counts": {
            **_counts(result.assessments),
            "alerts_of_disabled_sources": len(removed),
        },
        # Every alert a switched-off detection source reported: accounted for, never merged.
        "disabled_source_alerts": [
            {
                "raw_id": finding["raw_id"],
                "tool": finding["tool"],
                "rule_id": finding.get("rule_id"),
                "source_id": getattr(
                    source_of(cell, finding["tool"], str(finding.get("rule_id") or "")), "id", None
                ),
                "path": finding.get("reported_path"),
                "start_line": (finding.get("reported_region") or {}).get("startLine"),
                "status": "source_disabled",
            }
            for finding in removed
        ],
    }
    where = sidecar or output
    _write_json(where / "cell-run.json", cell_run)
    _write_json(where / "contributions.json", contributions)
    return CellRun(cell=cell, result=result, cell_run=cell_run, contributions=contributions)


def replay_cell(
    cell: CellConfig,
    *,
    settings: Settings,
    stored: Path,
    source: Path,
    files: list[str],
    output: Path,
    provider: EvidenceProvider | None = None,
    candidates: Mapping[str, str] | None = None,
) -> CellRun:
    """Run a cell with a priority member on the stored tool outputs of one snapshot.

    `stored` is a folder a priority member wrote. It is copied to `output` (which must not
    exist: a run never writes into another run's folder), so the staged rule files and tool
    configurations the member hashes are there, and the member's entry point then runs on the
    stored alerts. The call locator and the project's own proofs read `source` as text. No tool
    runs, nothing of `source` is imported or executed.
    """
    if not isinstance(cell.member, ScanProfile):
        raise CellRunError("replay_cell reads the stored files of a priority member")
    config = cell.effective_member.configs[cell.language]
    if "constant_origin" in (config.get("adjudication") or {}):
        raise CellRunError(
            "A member that asks Joern (rule G9) cannot be replayed from stored files"
        )
    if output.exists():
        raise CellRunError(f"Run folder exists, choose a new one: {output}")
    run = json.loads((stored / "run.json").read_text(encoding="utf-8"))
    removed: list[Finding] = []
    shutil.copytree(stored, output)
    return run_cell(
        cell,
        settings=settings.model_copy(update={"scanner_workers": run["scanner_workers"]}),
        source=source,
        files=files,
        output=output,
        snapshot_sha256=run["snapshot_sha256"],
        run_pipeline_fn=stored_pipeline(stored, config, removed),
        invoke_fn=stored_invoke(stored),
        input_kind="stored",
        provider=provider,
        candidates=candidates,
        removed=removed,
    )
