"""The safety-policy step of a composite scan, and the evidence dossier of every unit.

A composite profile that names `safety_policy` (`app.scanners.profile.SafetyPolicySpec`) runs
its members as any composite does; this step is hooked in after each member's adjudication
(`families.MemberHook`). It reviews every proposal of a rule to filter a unit:

- the evidence provider of the family and language derives the unit's evidence state from the
  stored proof and from the source text (`app.triage.evidence_providers`);
- `app.triage.safety_policy.decide` decides: safe on evidence stays filtered, a conditional
  state and a state without enough evidence are kept for review;
- a filter is REFUSED when no proof of it names a file and a line, or when the coverage of the
  analysis behind the unit is not known (`EVIDENCE_NOT_TRACEABLE`, `COVERAGE_NOT_KNOWN`).

The step never filters a unit the member kept and never changes the member's `adjudication`
record. Every unit the scan stores then gets its dossier (`app.triage.dossier`): the units of a
member that failed and the units no member ranked included.

This module does not use the cell layer (`app.scanners.cells`, `cell_core`).
"""

from __future__ import annotations

import dataclasses
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Final, cast

from app.scanners.acquisition import load_source_texts
from app.scanners.profile import (
    AnyProfile,
    DetectionProfile,
    SafetyPolicySpec,
    ScanProfile,
)
from app.scanners.sarif_reader import SEMGREP_TIMEOUT_THRESHOLD, read_run_file
from app.triage import dossier
from app.triage.evidence_providers import EvidenceContext, provider_for
from app.triage.reconcile import normalized_path
from app.triage.safety_policy import (
    CONDITIONAL_FILTERED,
    COVERAGE_NOT_KNOWN,
    EVIDENCE_NOT_TRACEABLE,
    FILTER,
    FILTERED,
    FILTERED_ON_EVIDENCE_CODES,
    KEPT,
    NOT_ENOUGH_EVIDENCE,
    RECORDED_CONDITIONS,
    RULE_KEPT_CONDITIONAL,
    decide,
    rule_decision_of,
)
from app.workflows.scans.results import LanguageResult

LOCATOR_STEP: Final = "sink-locator"
RECORD_KEY: Final = "policy_decision"
DOSSIER_KEY: Final = "dossier"
SUMMARY_SCHEMA: Final = "policy-summary-v1"
_SEMGREP_EVIDENCE: Final = "semgrep-evidence"
_CODEQL_EVIDENCE: Final = "codeql-evidence"
# What each rule of a priority member reads: its evidence step and its detection source.
_PRIORITY_RULE_STEPS: Final[dict[str, tuple[str, ...]]] = {
    "G1_CODEQL_SAFETY_EVIDENCE": (_CODEQL_EVIDENCE, "codeql"),
    "G5_JS_CONSTANT_OR_NUMERIC_COMMAND": (_CODEQL_EVIDENCE, "codeql"),
    "G3_SEMGREP_DEAD_BRANCH": (_SEMGREP_EVIDENCE,),
    "G4_JS_CONSTANT_COMMAND": (_SEMGREP_EVIDENCE,),
    "G8_CONSTANT_ARGV": (_SEMGREP_EVIDENCE,),
    "G2_LITERAL_COMMAND": ("bandit",),
    "G9_CONSTANT_ORIGIN": ("joern-confirm",),
}


# ------------------------------------------------------------------ helpers (no cell layer)


def step_records(result: LanguageResult) -> dict[str, Mapping[str, Any]]:
    return {name: cast(Mapping[str, Any], step) for name, step in result.pipeline.steps.items()}


def refuting_rules(assessment: Mapping[str, Any]) -> set[str]:
    """The rules that refuted a reason of the unit, wherever the member's record names them."""
    adjudication = assessment.get("adjudication") or {}
    rules = {str(rule) for rule in adjudication.get("rules") or []}
    if adjudication.get("rule"):
        rules.add(str(adjudication["rule"]))
    rules |= {
        str(reason["refuted_by"])
        for reason in adjudication.get("reasons") or []
        if isinstance(reason, Mapping) and reason.get("refuted_by")
    }
    return rules


def source_reader(source: Path | None, language: str) -> Callable[[str], str | None] | None:
    """A reader of the snapshot's text for the evidence providers; text only, nothing runs."""
    if source is None:
        return None

    def read(path: str) -> str | None:
        try:
            return load_source_texts(source, [path], language).get(path)
        except (OSError, ValueError):
            return None

    return read


def all_texts(
    source: Path | None, files: Sequence[str], language: str
) -> Callable[[], Mapping[str, str]] | None:
    """A reader of every source text of the language, read once and only when asked."""
    if source is None:
        return None
    cache: dict[str, str] = {}

    def read() -> Mapping[str, str]:
        if not cache and files:
            try:
                cache.update(load_source_texts(source, list(files), language))
            except (OSError, ValueError):
                return {}
        return cache

    return read


def semgrep_threshold(record: Mapping[str, Any]) -> tuple[int, str]:
    """The file-abandon threshold of a Semgrep step, and where it comes from.

    Semgrep stops analysing a file after that many rule timeouts and its log never says so. The
    threshold is that of THE RUN: `--timeout-threshold` of the step's own stored command line,
    or Semgrep's default when the command line has no such option. A step record without a
    command line gives 0 (no file is read as abandoned): the threshold of the run is not known,
    so the file stays `unknown`. Neither `failed` nor `unknown` is ever analysed.
    """
    argv = record.get("argv")
    if not isinstance(argv, list):
        return 0, "unknown: the step record holds no command line"
    words = [str(word) for word in argv]
    for index, word in enumerate(words):
        value = word.partition("=")[2] if word.startswith("--timeout-threshold=") else None
        if word == "--timeout-threshold" and index + 1 < len(words):
            value = words[index + 1]
        if value is not None and value.isdigit():
            return int(value), "the step's own command line"
    return SEMGREP_TIMEOUT_THRESHOLD, "Semgrep's default: the step's command line has no option"


def file_coverage(
    steps: Mapping[str, str],
    unit: Mapping[str, Any],
    result: LanguageResult,
    folder: Path,
    source: Path | None,
    readings: dict[tuple[Path, str], Any] | None = None,
    log_of: Callable[[str], Path] | None = None,
) -> tuple[bool | None, dict[str, str]]:
    """On partial steps: the state of the unit's file in each of them, and their sum.

    A tool's log is read by the SARIF reader's three-state coverage
    (`sarif_reader.FileCoverage.state`: analysed, failed, unknown). Only `analysed` in
    every partial step counts as analysed (True); one `failed` gives False; anything else,
    a log that cannot be read included, is unknown (None), which is never analysed.
    `readings` keeps the logs already read, for a caller that asks about many units;
    `log_of` names the log of a step when it is not `<folder>/<step>.sarif`.
    """
    partial = [name for name, status in steps.items() if status == "partial"]
    if not partial:
        return None, {}
    path = normalized_path(unit.get("path"))
    states: dict[str, str] = {}
    records = step_records(result)
    for name in partial:
        states[name] = "unknown"
        if path is None:
            continue
        if name == LOCATOR_STEP:
            # The project's own locator names every file it could not parse.
            named = records.get(name, {}).get("unparsed_files")
            if isinstance(named, list) and named:
                failed = path in {normalized_path(str(item)) for item in named}
                states[name] = "failed" if failed else "analysed"
            continue
        try:
            key = (folder, name)
            if readings is None or key not in readings:
                reading = read_run_file(
                    log_of(name) if log_of is not None else folder / f"{name}.sarif",
                    source_root=source,
                    semgrep_timeout_threshold=semgrep_threshold(records.get(name, {}))[0],
                )
                if readings is not None:
                    readings[key] = reading
            else:
                reading = readings[key]
            states[name] = reading.coverage.state(path)
        except (AttributeError, KeyError, OSError, TypeError, ValueError):
            states[name] = "unknown"
    if "failed" in states.values():
        return False, states
    return (True if set(states.values()) == {"analysed"} else None), states


def filtered_bucket(code: object) -> str:
    """The count a filtered unit belongs to, by the code of the policy's decision.

    Only `filtered_on_evidence` is "filtered as safe on evidence". A decision that rests on a
    declared assumption or on a recorded rule condition is conditional and is counted apart;
    without a policy decision no state is derived for what a member filtered.
    """
    if code in FILTERED_ON_EVIDENCE_CODES:
        return "filtered_on_evidence"
    if code == CONDITIONAL_FILTERED:
        return "filtered_under_declared_assumptions"
    if code == RECORDED_CONDITIONS:
        return "filtered_under_recorded_rule_conditions"
    return "filtered_by_member_state_not_derived"


def needed_steps(
    member: AnyProfile | None, rules: Sequence[str], every: Sequence[str]
) -> list[str]:
    """The steps and detection sources the given rules read, with the call locator.

    A rule this table does not know reads `every` step of the member's run: nothing unknown is
    taken as complete.
    """
    needed: list[str] = []
    for rule in rules:
        if isinstance(member, ScanProfile):
            needed.extend(_PRIORITY_RULE_STEPS.get(rule, tuple(every)))
        elif isinstance(member, DetectionProfile):
            evidence = {
                spec.rule for spec in (member.evidence, member.value_evidence) if spec is not None
            }
            needed.extend((_CODEQL_EVIDENCE, "codeql") if rule in evidence else ("codeql",))
        else:
            # A safety-evidence profile, or a member this step was not told about.
            needed.extend(("codeql",) if member is not None else tuple(every))
    if isinstance(member, ScanProfile):
        needed.append(LOCATOR_STEP)
    return list(dict.fromkeys(needed))


# ----------------------------------------------------------------------------- the step


class PolicyStep:
    """`families.MemberHook` of a composite scan whose profile names a safety policy."""

    def __init__(
        self,
        spec: SafetyPolicySpec,
        *,
        members: Mapping[str, AnyProfile],
        language: str,
        source: Path | None,
        files: Sequence[str] = (),
        read_text: Callable[[str], str | None] | None = None,
        read_all: Callable[[], Mapping[str, str]] | None = None,
    ) -> None:
        self.spec = spec
        self.language = language
        # Analysis family -> the member that serves it for this language.
        self.members = dict(members)
        self.source = source
        self._read_text = read_text or source_reader(source, language)
        self._read_all = read_all or all_texts(source, files, language)
        self._coverage: dict[str, dict[str, Any]] = {}
        self._readings: dict[tuple[Path, str], Any] = {}

    # -- MemberHook ---------------------------------------------------------------------

    def after_adjudication(
        self, family: str, result: LanguageResult, folder: Path
    ) -> LanguageResult:
        member = self.members.get(family)
        provider = provider_for(family, self.language)
        explain = getattr(provider, "explain_kept", None)
        every = {
            name: str(step.get("status", "not_run")) for name, step in step_records(result).items()
        }
        by_unit = {unit["unit_id"]: unit for unit in result.units}
        assessments: list[dict[str, Any]] = []
        changed = False

        def log_of(name: str) -> Path:
            own = folder / f"{name}.sarif"
            if own.is_file():
                return own
            # A member's pass on the shared database writes its log beside the primary's logs,
            # under the name of the pass: `<tool>-<family>.sarif`.
            return folder.parent.parent / f"{name}-{family}.sarif"

        for assessment in result.assessments:
            unit: Mapping[str, Any] = by_unit.get(assessment["unit_id"]) or {}
            complete, states = file_coverage(
                every, unit, result, folder, self.source, self._readings, log_of
            )
            self._coverage[str(assessment["unit_id"])] = dossier.coverage_record(
                every, states, complete
            )
            context = EvidenceContext(unit=unit, read_text=self._read_text, read_all=self._read_all)
            if rule_decision_of(assessment) != FILTER:
                shown = explain(assessment, context) if explain is not None else None
                verdict = decide(shown, mode=self.spec.mode) if shown is not None else None
                if verdict is None or verdict.code != RULE_KEPT_CONDITIONAL:
                    assessments.append(assessment)
                    continue
                # The rules kept the unit; the provider shows under which assumptions it would
                # be safe. Nothing is filtered: the disposition is the member's.
                record = verdict.record(steps={}, derivation=provider.name)
                record.update(
                    file_coverage={}, previous_disposition=assessment.get("disposition", "review")
                )
                assessments.append({**assessment, RECORD_KEY: record})
                changed = True
                continue
            needed = needed_steps(member, sorted(refuting_rules(assessment)), list(every))
            statuses = {name: every.get(name, "not_run") for name in needed}
            analysed, coverage = file_coverage(
                statuses, unit, result, folder, self.source, self._readings, log_of
            )
            evidence = provider.derive(
                assessment, steps=statuses, file_analysed=analysed, context=context
            )
            decision = decide(evidence, mode=self.spec.mode)
            record = decision.record(steps=statuses, derivation=provider.name)
            record.update(file_coverage=coverage, previous_disposition="filtered")
            item = {**assessment, RECORD_KEY: record}
            if decision.decision == FILTERED:
                refusal = self._refusal(unit, item, result, statuses)
                if refusal is not None:
                    record.update(decision=KEPT, code=refusal, state=NOT_ENOUGH_EVIDENCE)
            if record["decision"] == KEPT:
                item["disposition"] = "review"
            assessments.append(item)
            changed = True
        return dataclasses.replace(result, assessments=assessments) if changed else result

    def after_lists(
        self, family: str, result: LanguageResult, folder: Path, sidecar: Path
    ) -> LanguageResult:
        return result

    # -- the refusal rule ---------------------------------------------------------------

    def _refusal(
        self,
        unit: Mapping[str, Any],
        assessment: Mapping[str, Any],
        result: LanguageResult,
        statuses: Mapping[str, str],
    ) -> str | None:
        """Why a filter the policy allowed is refused all the same, or None.

        No unit is removed whose dossier would lack code evidence (no proof of the decision
        names a file and a line) or whose coverage is not known: a step the rules read has
        no recorded status, or the member's run behind the unit is not complete and the
        unit's file is not known to have been analysed in every partial step (a failed
        step leaves it unknown). The second test is the one the completeness checker
        applies to a removed unit (`dossier.coverage_known`).
        """
        findings = {finding["raw_id"]: finding for finding in result.pipeline.findings}
        evidence = dossier.code_evidence(
            unit, assessment, findings, assessment.get(RECORD_KEY) or {}
        )
        if not dossier.traceable(evidence):
            return EVIDENCE_NOT_TRACEABLE
        if not statuses or any(status == "not_run" for status in statuses.values()):
            return COVERAGE_NOT_KNOWN
        if not dossier.coverage_known(self._coverage.get(str(assessment["unit_id"])) or {}):
            return COVERAGE_NOT_KNOWN
        return None

    # -- dossiers -----------------------------------------------------------------------

    def with_dossiers(self, composite: Any) -> Any:
        """`composite` (a `families.CompositeResult`), every unit's assessment with its dossier.

        Units the hook never saw — of a member that failed, or held because no member ranked
        them — get the coverage the language's steps give them: no file state is known.
        """
        findings = {finding["raw_id"]: finding for finding in composite.findings}
        language_steps = {
            name: str(step.get("status", "not_run")) for name, step in composite.steps.items()
        }

        def attach(
            family: str,
            member: str | None,
            units: Sequence[Mapping[str, Any]],
            assessments: Sequence[Mapping[str, Any]],
            steps: Mapping[str, str],
        ) -> list[dict[str, Any]]:
            by_unit = {unit["unit_id"]: unit for unit in units}
            out: list[dict[str, Any]] = []
            for assessment in assessments:
                unit = by_unit[assessment["unit_id"]]
                coverage = self._coverage.get(str(assessment["unit_id"]))
                if coverage is None:
                    coverage = dossier.coverage_record(steps, {}, None)
                record = dossier.build(
                    unit,
                    assessment,
                    findings,
                    family=family,
                    language=self.language,
                    member=member,
                    policy_version=self.spec.version,
                    mode=self.spec.mode,
                    coverage=coverage,
                )
                out.append({**assessment, DOSSIER_KEY: record})
            return out

        families = []
        for part in composite.families:
            if part.result is None:
                families.append(part)
                continue
            serving = {
                name: str(step.get("status", "not_run"))
                for name, step in composite.steps.items()
                if part.family in (step.get("serves") or [])
            }
            done = attach(
                part.family, part.profile_id, part.result.units, part.result.assessments, serving
            )
            families.append(
                dataclasses.replace(part, result=dataclasses.replace(part.result, assessments=done))
            )
        held = [
            dataclasses.replace(
                part,
                assessments=attach(part.family, None, part.units, part.assessments, language_steps),
            )
            for part in composite.held
        ]
        return dataclasses.replace(composite, families=families, held=held)


def summary(spec: SafetyPolicySpec, assessments: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """What the policy did in one language run; the filtered counts are never added up."""
    counts: Counter[str] = Counter()
    by_family: dict[str, Counter[str]] = {}
    for assessment in assessments:
        record: Mapping[str, Any] = assessment.get(RECORD_KEY) or {}
        found: Mapping[str, Any] = assessment.get(DOSSIER_KEY) or {}
        family = by_family.setdefault(str(found.get("family") or "unknown"), Counter())
        disposition = str(assessment.get("disposition", "review"))
        names = ["units", f"disposition_{disposition}"]
        if disposition == "filtered":
            names.append(filtered_bucket(record.get("code")))
        if record.get("rule_decision") == FILTER:
            names.append("rule_proposals")
            names.append(f"state_{record.get('state')}")
            if record.get("decision") == KEPT:
                names.append("kept_by_policy")
        for name in names:
            counts[name] += 1
            family[name] += 1
    return {
        "schema": SUMMARY_SCHEMA,
        "policy": spec.version,
        "mode": spec.mode,
        "counts": dict(sorted(counts.items())),
        "families": {
            name: dict(sorted(count.items())) for name, count in sorted(by_family.items())
        },
    }
