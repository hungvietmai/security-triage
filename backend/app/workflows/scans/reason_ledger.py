"""Attach the reason ledger to a CWE-22 safety-evidence run (path-traversal-v0.4 and v0.5).

`analysis.scan_language_evidence` ranks a complete run per location and ranks nothing on an
incomplete one. For a profile listed in `LEDGER_PROFILES`, `task.scan_snapshot` passes the
result through `apply_reason_ledger`, which adds the ledger of `app.triage.safety_ledger`
(`per-reason-v1`) or `app.triage.safety_ledger_v2` (`per-reason-v2`, which also keeps a location
whose flows cannot be named):

- complete run: the same units, priorities and dispositions, with each decision's why;
- incomplete run: the baseline locations as units kept at U, every reason `not_checked`
  (`run_incomplete`), instead of units held without a ledger by `families.hold_unranked`.

Profiles not listed are returned unchanged. A composite scan's Python CWE-22 member goes through the
same function (`families.scan_language_families`).
"""

from __future__ import annotations

import dataclasses

from app.scanners.profile import DetectionProfile, EvidenceProfile
from app.triage.path_evidence_ledger import apply_path_evidence_ledger
from app.triage.safety_evidence import assess_with_evidence
from app.triage.safety_ledger import apply_ledger
from app.triage.safety_ledger_v2 import apply_ledger_v2
from app.workflows.scans.detection import EVIDENCE_STEP
from app.workflows.scans.results import LanguageResult

# Profile ID -> adjudication mode its manifest declares (`adjudication.reasons`).
LEDGER_PROFILES = {"path-traversal-v0.4": "per-reason-v1", "path-traversal-v0.5": "per-reason-v2"}
_LEDGERS = {"per-reason-v1": apply_ledger, "per-reason-v2": apply_ledger_v2}


def apply_reason_ledger(
    result: LanguageResult, profile: EvidenceProfile, *, snapshot_sha256: str
) -> LanguageResult:
    """The run with a ledger on every assessment, or unchanged for any other profile."""
    if profile.profile_id not in LEDGER_PROFILES:
        return result
    findings = result.pipeline.findings
    complete = result.pipeline.status == "completed"
    units, assessments = result.units, result.assessments
    if not complete:
        if not findings:
            return result
        try:
            units, assessments = assess_with_evidence(
                findings,
                snapshot_sha256=snapshot_sha256,
                baseline_rule=profile.baseline_rule,
                evidence_rule=profile.evidence_rule,
                provenance={
                    "policy_id": profile.policy_id,
                    "policy_version": profile.policy_version,
                    "policy_sha256": profile.policy_sha256,
                    "spec_sha256": profile.specification_sha256,
                    "rule_claims_version": "not-applicable",
                    "rule_claims_sha256": "",
                    "reconciler_version": result.unit_version,
                },
            )
        except ValueError:
            # The two queries' partial results do not line up: hold the alerts as before.
            return result
    if not units:
        return result
    ledger = _LEDGERS[LEDGER_PROFILES[profile.profile_id]]
    return dataclasses.replace(
        result,
        units=list(units),
        assessments=ledger(
            units,
            assessments,
            findings,
            baseline_rule=profile.baseline_rule,
            evidence_rule=profile.evidence_rule,
            complete=complete,
        ),
    )


# Detection member -> ledger its manifest declares for its evidence rule (`adjudication.reasons`).
PATH_EVIDENCE_LEDGER_PROFILES = {"path-traversal-js-v0.4": "per-reason-v1"}


def apply_path_evidence_reasons(
    result: LanguageResult, profile: DetectionProfile, *, language: str
) -> LanguageResult:
    """A detection member's G6 decisions with the G6 ledger, or the run unchanged.

    Only a member listed in `PATH_EVIDENCE_LEDGER_PROFILES`, and only for a language its evidence
    pack covers. A failed run made no units, so there is nothing to explain.
    """
    evidence = profile.evidence
    if (
        profile.profile_id not in PATH_EVIDENCE_LEDGER_PROFILES
        or evidence is None
        or language not in evidence.languages
        or not result.units
    ):
        return result
    step = result.pipeline.steps.get(EVIDENCE_STEP)
    return dataclasses.replace(
        result,
        assessments=apply_path_evidence_ledger(
            result.units,
            result.assessments,
            findings=result.pipeline.findings,
            evidence_findings=result.pipeline.evidence_findings,
            evidence_status=step["status"] if step else None,
            complete=result.pipeline.status == "completed",
            control_rule=evidence.control_rule,
            evidence_rule=evidence.evidence_rule,
            filterable_rules=evidence.filterable_rules,
        ),
    )
