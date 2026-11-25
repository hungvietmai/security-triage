"""The review scope of a priority profile's language run (command-injection-v0.9 and v0.10).

A priority profile's language config may name `"review_scope"` (`profile.REVIEW_SCOPES`). After
`analysis.scan_language` has reconciled, assessed and adjudicated the run,
`apply_member_review_scope` moves the units that are still in the review list and lie in a file the
scope leaves out to the disposition `out_of_scope` (`app.triage.scoped_review`). A unit an evidence
rule filtered is not touched. Units, alerts, priorities and adjudication records stay as they are.

Every caller of `scan_language` goes through `scope_and_store`, which also rewrites the run's
`assessments.json`: `task.scan_snapshot` (a single-profile scan), `families.scan_language_families`
(the primary member of a composite scan) and the development CLI `scripts/scan_families.py` (a
member scanned alone). A profile whose config names no scope gets its result back unchanged, object
for object, and no file is written. Alerts a failed run could not rank are held later
(`families.hold_unranked`) and are not scoped: nothing was assessed.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

from app.scanners.profile import ScanProfile
from app.triage.scoped_review import scope_review_list
from app.workflows.scans.results import LanguageResult


def apply_member_review_scope(
    result: LanguageResult, profile: ScanProfile, *, language: str
) -> LanguageResult:
    """The run with its declared review scope applied, or the same object when nothing changes."""
    scope = profile.configs[language].get("review_scope")
    if scope is None or not result.assessments:
        return result
    assessments = scope_review_list(result.units, result.assessments, scope=scope)
    if all(
        after["disposition"] == before["disposition"]
        for before, after in zip(result.assessments, assessments, strict=True)
    ):
        return result
    return dataclasses.replace(result, assessments=assessments)


def scope_and_store(
    result: LanguageResult, profile: ScanProfile, *, language: str, folder: Path
) -> LanguageResult:
    """`apply_member_review_scope`, with `folder`'s assessments file rewritten when a unit moved."""
    scoped = apply_member_review_scope(result, profile, language=language)
    if scoped is not result:
        text = json.dumps(scoped.assessments, indent=2, ensure_ascii=False)
        (folder / "assessments.json").write_text(text + "\n", encoding="utf-8")
    return scoped
