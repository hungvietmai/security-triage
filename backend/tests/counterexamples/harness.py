"""Drive the product's own assessment and adjudication with a small source and scripted tool output.

No scanner runs. The scripted part is only what the scanners would have written (findings in the
stored format, step records, the JavaScript sink locator's JSON, Joern's confirmation file); the
sink locators, reconciliation, claim classification, priority policy, the project's own proofs,
the evidence indexes and the adjudication are the product's code, reached through
`app.workflows.scans.analysis._assess_pipeline` exactly as a scan reaches them.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any, cast

from app.scanners.pipeline import PipelineResult
from app.scanners.process import ProcessRecord
from app.scanners.profile import ScanProfile, load_any_profile
from app.scanners.provenance import pinned_file
from app.scanners.sarif import Finding
from app.scanners.semgrep import stage_rule
from app.triage.reconcile import ReconciledUnit
from app.triage.sinks_python import locate_python_sinks
from app.triage.types import SinkRecord, Span
from app.workflows.scans import analysis
from tests.counterexamples.model import (
    ENVIRONMENT_VARIABLES,
    INTERPRETER,
    SEARCH_PATH,
    Outcome,
    State,
)

ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "c" * 64
# Assumption identifiers the product records on a decision, in the suite's vocabulary. A1 reads
# "trusted runtime, executable search path and environment" (argv_proof.ASSUMPTION_A1).
DECLARED = {"A1": (SEARCH_PATH, INTERPRETER, ENVIRONMENT_VARIABLES)}


@cache
def scan_profile(profile_id: str) -> ScanProfile:
    profile = load_any_profile(ROOT, f"profiles/{profile_id}/profile.json")
    assert isinstance(profile, ScanProfile), profile_id
    return profile


def region(span: Mapping[str, Any]) -> dict[str, int]:
    return {k: int(span[k]) for k in ("startLine", "startColumn", "endLine", "endColumn")}


def finding(
    raw_id: str,
    rule_id: str,
    where: Mapping[str, Any] | None,
    *,
    path: str = "app.py",
    cwe: str = "CWE-78",
    raw_result: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """One alert as the pipeline stores it; the tool is the prefix of `raw_id`."""
    return {
        "raw_id": raw_id,
        "tool": raw_id.split(":")[0],
        "snapshot_sha256": SNAPSHOT,
        "rule_id": rule_id,
        # An alert without a location is stored as SARIF gives it: no path and an empty region.
        "reported_path": path if where is not None else None,
        "reported_region": region(where) if where is not None else {},
        "reported_cwes": [cwe],
        "message": "scripted alert",
        "sink_identity": None,
        "mapping_status": "unresolved",
        "technical_verdict": "unresolved",
        "scope_verdict": "unresolved",
        "raw_result": dict(raw_result or {}),
    }


def bandit(raw_id: str, test: str, where: Mapping[str, Any], severity: str) -> dict[str, Any]:
    return finding(
        raw_id,
        test,
        where,
        raw_result={"properties": {"issue_severity": severity, "issue_confidence": "HIGH"}},
    )


def code_flow(path: str, lines: Sequence[int]) -> dict[str, Any]:
    """A SARIF code flow with one reported path through `lines`."""
    steps = [
        {
            "location": {
                "physicalLocation": {
                    "artifactLocation": {"uri": path},
                    "region": {"startLine": line, "startColumn": 1},
                }
            }
        }
        for line in lines
    ]
    return {"codeFlows": [{"threadFlows": [{"locations": steps}]}]}


def python_sink(source: str, line: int, path: str = "app.py") -> SinkRecord:
    """The located call starting on `line` (the locator every default Python config uses)."""
    return next(s for s in locate_python_sinks(path, source) if s["span"]["startLine"] == line)


def command_span(sink: SinkRecord) -> Span:
    return sink["args"][0]["span"]


def argv_evidence(sink: SinkRecord, *, confirmed: int | None = None) -> list[dict[str, Any]]:
    """Semgrep's argv rules on a call's list: every element enumerated, the first `confirmed`
    (all when None) reported constant."""
    items = sink["args"][0].get("sequence_items") or []
    found: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        found.append(finding(f"semgrep-evidence:e{index}", "x.st-argv-element", item))
        if confirmed is None or index < confirmed:
            found.append(finding(f"semgrep-evidence:c{index}", "x.st-argv-constant-element", item))
    return found


def codeql_evidence(where: Mapping[str, Any], *, still_reported: bool) -> list[dict[str, Any]]:
    """The CWE-78 evidence pack: its control query repeats the flow; the evidence query repeats it
    only when the safety evidence does not remove it."""
    found = [finding("codeql-evidence:c0", "st/cwe-78/none", where)]
    if still_reported:
        found.append(finding("codeql-evidence:e0", "st/cwe-78/all", where))
    return found


def _stage(profile: ScanProfile, language: str, output: Path) -> None:
    """Stage the pinned rule files and screening configurations as the scanners do."""
    config = profile.configs[language]
    for index, rule in enumerate(config["semgrep_rules"]):
        stage_rule(rule, output / f"rule-{index}.yaml", repository_root=ROOT)
    for tool, name in analysis.SCREENING_CONFIGS.items():
        if tool in config:
            shutil.copyfile(pinned_file(config[tool]["config"], ROOT), output / name)


class _Invoke:
    """Stands in for the processes `_assess_pipeline` starts: the JavaScript locator and Joern."""

    def __init__(self, locator: list[dict[str, Any]], joern: str | None) -> None:
        self.locator = locator
        self.joern = joern

    def __call__(
        self,
        argv: Sequence[str | Path],
        cwd: Path,
        output: Path,
        name: str,
        timeout: float,
        env: Mapping[str, str] | None = None,
    ) -> ProcessRecord:
        del cwd, timeout, env
        if name == "sink-locator-javascript":
            payload = {"results": self.locator}
            (output / "sink-locator-v0.json").write_text(json.dumps(payload), encoding="utf-8")
            return {"status": "completed", "exit_code": 0}
        if name.startswith("joern-parse"):
            return {"status": "completed", "exit_code": 0, "seconds": 0.0}
        if name.startswith("joern"):
            if self.joern not in ("confirm", "confirm-other-line"):
                return {"status": self.joern or "failed", "exit_code": 1, "seconds": 0.0}
            params = [str(a) for a in argv]
            values = dict(p.split("=", 1) for p in params if "=" in p)
            seeds_file, out_file = Path(values["seedsFile"]), Path(values["outFile"])
            # "confirm-other-line": Joern answers about a call one line below each seed.
            shift = 1 if self.joern == "confirm-other-line" else 0
            rows = [
                {"path": p, "line": line + shift, "sink": kind, "status": "confirmed"}
                for p, line, kind in json.loads(seeds_file.read_text(encoding="utf-8"))
            ]
            out_file.write_text(json.dumps(rows), encoding="utf-8")
            return {"status": "completed", "exit_code": 0, "seconds": 0.0}
        raise AssertionError(f"unexpected process {name}")


def js_locator_result(source: str, call: str, path: str = "app.js") -> dict[str, Any]:
    """One sink-locator v2 result for the first occurrence of `call` in `source`."""

    def point(offset: int) -> dict[str, int]:
        before = source[:offset]
        return {
            "line": before.count("\n") + 1,
            "col": len(before.rsplit("\n", 1)[-1]) + 1,
            "offset": offset,
        }

    start = source.index(call)
    return {
        "check_id": "rules.sink-locator-v2-child-process-member",
        "path": path,
        "start": point(start),
        "end": point(start + len(call)),
    }


def text_span(source: str, text: str) -> dict[str, int]:
    """The SARIF-style span (1-based, end column exclusive) of the first occurrence of `text`."""
    start = source.index(text)
    end = start + len(text)

    def point(offset: int) -> tuple[int, int]:
        before = source[:offset]
        return before.count("\n") + 1, len(before.rsplit("\n", 1)[-1]) + 1

    (a, b), (c, d) = point(start), point(end)
    return {"startLine": a, "startColumn": b, "endLine": c, "endColumn": d}


def assess(
    profile_id: str,
    language: str,
    files: Mapping[str, str],
    findings: Sequence[Mapping[str, Any]],
    *,
    evidence_findings: Sequence[Mapping[str, Any]] = (),
    status: str = "completed",
    steps: Mapping[str, str] | None = None,
    sarif_logs: Mapping[str, str] | None = None,
    locator: Sequence[Mapping[str, Any]] = (),
    joern: str | None = None,
) -> Assessed:
    """Units and adjudicated assessments of one language run, from the product's own step."""
    profile = scan_profile(profile_id)
    config = profile.configs[language]
    # Every step completed unless `steps` says otherwise; `status` is the run's own status.
    step_status = {name: "completed" for name in config["scanners"]}
    adjudication = config.get("adjudication", {})
    if "semgrep_evidence" in adjudication:
        step_status["semgrep-evidence"] = "completed"
    if analysis.codeql_evidence_spec(config) is not None:
        step_status["codeql-evidence"] = "completed"
    step_status.update(steps or {})
    with tempfile.TemporaryDirectory() as tmp:
        source, output = Path(tmp) / "src", Path(tmp) / "out"
        source.mkdir()
        output.mkdir()
        for name, text in files.items():
            target = source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            # Bytes, not text: newline translation would move every offset the locator reports.
            target.write_bytes(text.encode("utf-8"))
        _stage(profile, language, output)
        for name, text in (sarif_logs or {}).items():
            (output / f"{name}.sarif").write_text(text, encoding="utf-8")
        result = PipelineResult(
            status=status,  # type: ignore[arg-type]
            steps={k: {"status": v, "exit_code": 0} for k, v in step_status.items()},
            findings=[cast(Finding, dict(f)) for f in findings],
            codeql_query_files=dict(config["codeql_query_sha256"]),
            codeql_pack_manifest="name: codeql/queries\n",
            evidence_findings=[cast(Finding, dict(f)) for f in evidence_findings],
        )
        units, assessments = analysis._assess_pipeline(
            result,
            language,
            profile=profile,
            source=source,
            files=sorted(files),
            output=output,
            invoke_fn=_Invoke([dict(r) for r in locator], joern),
        )
    materials = {
        "profile": profile_id,
        "language": language,
        "files": dict(files),
        "status": status,
        "steps": step_status,
        "findings": [dict(f) for f in findings],
        "evidence_findings": [dict(f) for f in evidence_findings],
        "partial_logs": dict(sarif_logs or {}),
        "second_engine": joern,
    }
    return Assessed(units, assessments, materials)


@dataclass(frozen=True)
class Assessed:
    """One language run's units and assessments, with the inputs that produced them."""

    units: list[ReconciledUnit]
    assessments: list[dict[str, Any]]
    materials: dict[str, Any]


def _start(unit: ReconciledUnit) -> int | None:
    span: Mapping[str, object] | None = unit.get("sink_span") or unit.get("reported_region")
    value = span.get("startLine") if span is not None else None
    return value if isinstance(value, int) else None


def outcome_at(run: Assessed, line: int | None, path: str | None) -> Outcome:
    """The decision on every unit of the call (or unmatched alert) starting on `line`; with
    `line` None, on the units whose alert names no location."""
    by_id = {a["unit_id"]: a for a in run.assessments}
    units = []
    for unit in run.units:
        if (line is None and unit.get("path") is None) or (
            line is not None and unit.get("path") == path and _start(unit) == line
        ):
            units.append(unit)
    chosen = [by_id[unit["unit_id"]] for unit in units]
    detail = {**run.materials, "units": units, "assessments": chosen}
    if not chosen:
        return Outcome(listed="absent", state="not-enough-evidence", detail=detail)
    decisions = [a.get("adjudication") or {} for a in chosen]
    kept = tuple(dict.fromkeys(k for d in decisions for k in d.get("kept_because", [])))
    if not all(a.get("disposition") == "filtered" for a in chosen):
        return Outcome("review", "not-enough-evidence", (), {}, kept, detail)
    rules = tuple(dict.fromkeys(r for d in decisions for r in d.get("rules", [])))
    # The product declares its assumption by identifier only; it records no basis for it.
    declared = {
        name: "" for d in decisions for x in d.get("assumptions", []) for name in DECLARED[x]
    }
    state: State = "conditionally-safe" if declared else "safe-on-evidence"
    return Outcome("filtered", state, rules, declared, kept, detail)
