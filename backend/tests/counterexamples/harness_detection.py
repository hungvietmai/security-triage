"""Drive the detection and safety-evidence members (CWE-89, CWE-22, CWE-79, CWE-918) as a scan does.

The scanners are scripted at the pipeline boundary only: `scan_language_detection` and
`scan_language_evidence` (with the reason ledgers a composite scan applies after them) are the
product's own functions, so unit building, rules G6 and G10, the CWE-22 ledgers and the review
scope run as in a scan of the default composite.
"""

from __future__ import annotations

import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any, cast

from app.core.config import get_settings
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import DetectionProfile, EvidenceProfile, load_any_profile
from app.scanners.sarif import Finding
from app.workflows.scans.analysis import scan_language_evidence
from app.workflows.scans.detection import scan_language_detection
from app.workflows.scans.reason_ledger import apply_path_evidence_reasons, apply_reason_ledger
from app.workflows.scans.results import LanguageResult
from tests.counterexamples.harness import ROOT, SNAPSHOT, _Invoke, finding
from tests.counterexamples.model import Listed, Outcome

FAMILY = {
    "CWE-89": "sql-injection",
    "CWE-22": "path-traversal",
    "CWE-79": "cross-site-scripting",
    "CWE-918": "ssrf",
}


@cache
def member(profile_id: str) -> DetectionProfile | EvidenceProfile:
    profile = load_any_profile(ROOT, f"profiles/{profile_id}/profile.json")
    assert isinstance(profile, (DetectionProfile, EvidenceProfile)), profile_id
    return profile


def related(path: str, line: int, *, start: int = 1, end: int = 60) -> dict[str, Any]:
    """A SARIF related location on `line` (a source, or the call that holds a path)."""
    return {
        "id": line,
        "physicalLocation": {
            "artifactLocation": {"uri": path},
            "region": {"startLine": line, "startColumn": start, "endLine": line, "endColumn": end},
        },
    }


def alert(
    raw_id: str,
    rule_id: str,
    where: Mapping[str, int] | None,
    *,
    path: str,
    cwe: str,
    sources: Sequence[int] | None = None,
    call_line: int | None = None,
    message: str = "scripted alert",
) -> dict[str, Any]:
    """An alert in the stored format; `sources` become related locations naming the flow's sources,
    `call_line` the related location of the call a G6 control result names."""
    raw: dict[str, Any] = {}
    if sources is not None:
        raw["relatedLocations"] = [related(path, line, start=5, end=12) for line in sources]
    if call_line is not None:
        raw["relatedLocations"] = [related(path, call_line)]
    found = finding(raw_id, rule_id, where, path=path, cwe=cwe, raw_result=raw)
    found["message"] = message
    return found


def line_region(line: int, start: int = 6, end: int = 24) -> dict[str, int]:
    return {"startLine": line, "startColumn": start, "endLine": line, "endColumn": end}


def _pipeline(
    findings: Sequence[Mapping[str, Any]],
    evidence: Sequence[Mapping[str, Any]],
    status: str,
    evidence_status: str | None,
) -> Any:
    def run(**kwargs: Any) -> PipelineResult:
        steps: dict[str, Any] = {
            name: {"status": status, "exit_code": 0} for name in kwargs["scanners"]
        }
        if evidence_status is not None:
            steps["codeql-evidence"] = {"status": evidence_status, "exit_code": 0}
        return PipelineResult(
            status=status,  # type: ignore[arg-type]
            steps=steps,
            findings=[cast(Finding, dict(f)) for f in findings] if status != "failed" else [],
            codeql_query_files=dict(kwargs["codeql_query_sha256"]),
            codeql_pack_manifest="name: codeql/queries\n",
            evidence_findings=[cast(Finding, dict(f)) for f in evidence],
        )

    return run


def run_member(
    profile_id: str,
    language: str,
    files: Mapping[str, str],
    findings: Sequence[Mapping[str, Any]],
    *,
    evidence: Sequence[Mapping[str, Any]] = (),
    status: str = "completed",
    evidence_status: str | None = None,
) -> MemberRun:
    """One language run of a detection or safety-evidence member, with its composite ledger."""
    materials = {
        "profile": profile_id,
        "language": language,
        "files": dict(files),
        "status": status,
        "evidence_status": evidence_status,
        "findings": [dict(f) for f in findings],
        "evidence_findings": [dict(f) for f in evidence],
    }
    profile = member(profile_id)
    settings = get_settings()
    with tempfile.TemporaryDirectory() as tmp:
        source, output = Path(tmp) / "src", Path(tmp) / "out"
        source.mkdir()
        output.mkdir()
        for name, text in files.items():
            target = source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(text.encode("utf-8"))
        pipeline = _pipeline(findings, evidence, status, evidence_status)
        if isinstance(profile, EvidenceProfile):
            result = scan_language_evidence(
                language,
                profile=profile,
                settings=settings,
                source=source,
                output=output,
                snapshot_sha256=SNAPSHOT,
                run_pipeline_fn=pipeline,
                invoke_fn=_Invoke([], None),
            )
            ledgered = apply_reason_ledger(result, profile, snapshot_sha256=SNAPSHOT)
            return MemberRun(ledgered, materials)
        family = next(name for name, pid in _MEMBERS if pid == profile_id)
        result = scan_language_detection(
            language,
            profile=profile,
            family=family,
            settings=settings,
            source=source,
            output=output,
            snapshot_sha256=SNAPSHOT,
            run_pipeline_fn=pipeline,
            invoke_fn=_Invoke([], None),
            files=sorted(files),
        )
        return MemberRun(apply_path_evidence_reasons(result, profile, language=language), materials)


@dataclass(frozen=True)
class MemberRun:
    """A member's language run and the inputs that produced it."""

    result: LanguageResult
    materials: dict[str, Any]


# (family, member) as the default composite pairs them, plus the experimental G10 member.
_MEMBERS = (
    ("path-traversal", "path-traversal-js-v0.4"),
    ("sql-injection", "sql-injection-v0.4"),
    ("sql-injection", "sql-injection-v0.9"),
    ("cross-site-scripting", "cross-site-scripting-v0.1"),
    ("ssrf", "ssrf-v0.1"),
)

# The review lists of the product: a unit filtered or out of scope has left the review list.
_LISTED = {"review": "review", "filtered": "filtered", "out_of_scope": "out-of-scope"}


def outcome(run: MemberRun, path: str | None, line: int | None) -> Outcome:
    """The decision on the units at (`path`, `line`); `line` None selects units without location."""
    result = run.result
    by_id = {a["unit_id"]: a for a in result.assessments}
    units = []
    for unit in result.units:
        region = unit.get("sink_span") or unit.get("reported_region") or {}
        start = region.get("startLine") if isinstance(region, Mapping) else None
        if (line is None and unit.get("path") is None) or (
            line is not None and unit.get("path") == path and start == line
        ):
            units.append(unit)
    chosen = [by_id[unit["unit_id"]] for unit in units]
    detail = {
        **run.materials,
        "steps": dict(result.pipeline.steps),
        "units": units,
        "assessments": chosen,
    }
    if not chosen:
        return Outcome(listed="absent", state="not-enough-evidence", detail=detail)
    listed = {_LISTED.get(str(a.get("disposition")), "review") for a in chosen}
    lists = {(a.get("review_list") or {}).get("list") for a in chosen}
    decisions = [a.get("adjudication") or {} for a in chosen]
    rules = tuple(dict.fromkeys(r for d in decisions for r in (d.get("rules") or [])))
    kept = tuple(dict.fromkeys(k for d in decisions for k in (d.get("kept_because") or [])))
    if listed == {"filtered"}:
        return Outcome("filtered", "safe-on-evidence", rules, {}, kept, detail)
    if "review" in listed and "reference" in lists:
        return Outcome("reference", "not-enough-evidence", (), {}, kept, detail)
    shown: Listed = "out-of-scope" if listed == {"out-of-scope"} else "review"
    return Outcome(shown, "not-enough-evidence", (), {}, kept, detail)
