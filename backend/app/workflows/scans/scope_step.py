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

For evidence-list-v2, a pipeline status other than `completed` keeps v1's placement without
applying the corroboration condition and records `run_complete: false` on each list entry.
For evidence-list-py-v1, an incomplete pipeline keeps every review-disposition unit on review
with `run_complete: false`; completed Python runs use corroboration without a tier condition.
Python py-v2 uses per-file coverage when known, retaining py-v1's records elsewhere.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from app.scanners.profile import ScanProfile
from app.scanners.sarif import unanalysed_files
from app.scanners.sarif_reader import unanalysed_files as read_unanalysed_files
from app.triage.evidence_list import PY_V2_VERSION, split_review_list
from app.triage.reconcile import normalized_path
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


def apply_member_review_list(
    result: LanguageResult, profile: ScanProfile, *, language: str, folder: Path | None = None
) -> LanguageResult:
    """The run with its declared evidence list recorded, or the same object without one.

    `"review_list"` (command-injection-js-v0.1/v0.2 and command-injection-py-v0.1/v0.2) marks
    every unit still under review with its
    list (`app.triage.evidence_list`): after adjudication and after the review scope, so a
    filtered or out-of-scope unit gets no entry. Nothing else of the run changes.
    V2 applies its corroboration condition only when the pipeline completed; otherwise it keeps
    v1's placement and records `run_complete: false` alongside corroboration.
    Python py-v1 keeps every review unit on review when incomplete, without a tier condition.
    Only py-v2 reads `folder` for partial Semgrep/Bandit SARIF coverage and maps the resulting
    file paths to unit IDs. Pathless units on a partial run also lack file coverage.
    Unknown coverage keeps the whole run on review.
    """
    version = profile.configs[language].get("review_list")
    if version is None or not result.assessments:
        return result
    if version == PY_V2_VERSION:
        files = _py_v2_incomplete_files(result, profile.configs[language], folder)
        normalized_files = {normalized_path(path) for path in files or ()}
        incomplete_units = frozenset(
            unit["unit_id"]
            for unit in result.units
            if files is not None
            and (
                normalized_path(unit["path"]) in normalized_files
                or (result.pipeline.status == "partial" and unit["path"] is None)
            )
        )
        return dataclasses.replace(
            result,
            assessments=split_review_list(
                result.assessments,
                version=version,
                complete=result.pipeline.status == "completed",
                incomplete_units=incomplete_units,
                run_unknown=files is None,
            ),
        )
    return dataclasses.replace(
        result,
        assessments=split_review_list(
            result.assessments, version=version, complete=result.pipeline.status == "completed"
        ),
    )


def _py_v2_required_steps(result: LanguageResult, config: Mapping[str, Any]) -> set[str]:
    """Steps expected under pipeline.run_pipeline's conditions and analysis.scan_language.

    Each configured scanner has a version step. CodeQL creation follows a successful version
    check; its configured safety/construction evidence runs only after completed analysis.
    Configured Semgrep evidence follows a returned detection record (even partial), after a
    successful version check. The sink locator runs unless the pipeline failed outright.
    """
    steps = result.pipeline.steps
    scanners = set(config["scanners"])
    required = scanners | {f"{name}-version" for name in scanners}
    if result.pipeline.status != "failed":
        required.add("sink-locator")
    adjudication = config.get("adjudication", {})
    codeql_version = steps.get("codeql-version")
    codeql = steps.get("codeql")
    semgrep_version = steps.get("semgrep-version")
    if "codeql" in scanners and codeql_version and codeql_version["status"] == "completed":
        required.add("codeql-create")
    if (
        "codeql" in scanners
        and codeql is not None
        and codeql["status"] == "completed"
        and any(
            adjudication.get(key) is not None
            for key in ("codeql_evidence", "codeql_construction_evidence")
        )
    ):
        required.add("codeql-evidence")
    if (
        "semgrep" in scanners
        and "semgrep" in steps
        and semgrep_version is not None
        and semgrep_version["status"] == "completed"
        and adjudication.get("semgrep_evidence") is not None
    ):
        required.add("semgrep-evidence")
    return required


def _py_v2_incomplete_files(
    result: LanguageResult, config: Mapping[str, Any], folder: Path | None
) -> frozenset[str] | None:
    """Known incomplete paths, or None if any required coverage cannot be trusted per file."""
    steps = result.pipeline.steps
    if result.pipeline.status == "failed" or _py_v2_required_steps(result, config) - steps.keys():
        return None
    locator = steps["sink-locator"]
    unparsed = locator.get("unparsed_files")
    if config.get("python_locator") == "python-sinks-v3" and (
        not isinstance(unparsed, list) or not all(isinstance(path, str) for path in unparsed)
    ):
        return None
    files: set[str] = set()
    for name, step in steps.items():
        if step["status"] == "completed":
            continue
        if step["status"] != "partial":
            return None
        if name == "sink-locator":
            if not isinstance(unparsed, list) or not unparsed:
                return None
            if not all(isinstance(path, str) for path in unparsed):
                return None
            files.update(unparsed)
        elif name in {"semgrep", "bandit"} and folder is not None:
            try:
                # Like analysis._unanalysed, read SARIF URIs without percent-decoding or
                # resolving absolute URIs to relative paths.
                named = unanalysed_files((folder / f"{name}.sarif").read_bytes())
                if config.get("sarif_reader") is not None:
                    # The config names a reader: the files are that reader's.
                    named = read_unanalysed_files(
                        (folder / f"{name}.sarif").read_bytes(), reader=config["sarif_reader"]
                    )
            except (AttributeError, OSError, TypeError):
                # Missing/unreadable logs and malformed SARIF shapes cannot establish coverage.
                return None
            if not named:
                return None
            files.update(named)
        else:
            return None
    if result.pipeline.status == "partial" and not files:
        return None
    return frozenset(files)


def scope_and_store(
    result: LanguageResult, profile: ScanProfile, *, language: str, folder: Path
) -> LanguageResult:
    """The review scope, then the evidence list; `folder`'s assessments file is rewritten when
    either changed the run."""
    scoped = apply_member_review_scope(result, profile, language=language)
    scoped = apply_member_review_list(scoped, profile, language=language, folder=folder)
    if scoped is not result:
        text = json.dumps(scoped.assessments, indent=2, ensure_ascii=False)
        (folder / "assessments.json").write_text(text + "\n", encoding="utf-8")
    return scoped
