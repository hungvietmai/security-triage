"""Measured SQL value evidence and Bandit-based lists; dispositions never change."""

import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol

from app.triage import sql_value_combine, sql_value_origins, sql_value_types
from app.triage.reconcile import ReconciledUnit, _region
from app.triage.sql_value_types import PyrightRun

logger = logging.getLogger(__name__)

SQL_PASS_TO_TOOL = {f"{tool}-sql-injection": tool for tool in ("bandit", "semgrep", "codeql")}


class ValueEvidence(Protocol):
    """Read-only view of the scanner's ValueEvidence, keeping triage independent."""

    @property
    def rule(self) -> str: ...

    @property
    def version(self) -> str: ...

    @property
    def queries(self) -> dict[str, str]: ...

    @property
    def text_rule(self) -> str: ...

    @property
    def call_rule(self) -> str: ...

    @property
    def pyright_version(self) -> str: ...

    @property
    def pyright_timeout_seconds(self) -> int: ...


@dataclass(frozen=True)
class ValueStepResult:
    moved: frozenset[str]
    status: Literal["completed", "failed"]
    reason: str | None
    proofs: dict[str, dict[str, Any]]


def _project(
    units: Sequence[ReconciledUnit], findings: Sequence[Mapping[str, Any]], source: Path
) -> list[dict[str, Any]]:
    indexed = {finding["raw_id"]: finding for finding in findings}
    projected = []
    for unit in units:
        alerts = []
        for raw_id in unit["raw_finding_ids"]:
            finding = indexed[raw_id]
            # Adapters retain the pass in raw IDs even when tool is normalized to its base name.
            tool_pass = raw_id.partition(":")[0]
            if tool_pass not in SQL_PASS_TO_TOOL:
                continue
            locations: Any = finding["raw_result"].get("locations") or [{}]
            snippet = (
                locations[0].get("physicalLocation", {}).get("region", {}).get("snippet") or {}
            )
            alerts.append(
                {
                    "raw_id": raw_id,
                    "tool": SQL_PASS_TO_TOOL[tool_pass],
                    "rule": finding["rule_id"],
                    "region": {
                        key: finding["reported_region"].get(key)
                        for key in ("startLine", "startColumn", "endLine", "endColumn")
                    },
                    "snippet": (snippet.get("text") or "")[:400],
                }
            )
        if not alerts:
            raise ValueError("A SQL unit has no alerts")
        projected.append(
            {
                "unit_id": unit["unit_id"],
                "repository": "scan",
                "source_root": str(source.resolve()),
                "path": unit["path"],
                "callee": None,
                "mapping_status": unit["mapping_status"],
                "sink_span": None
                if unit["sink_kind"] == "reported-location"
                else unit["sink_span"],
                "alerts": alerts,
            }
        )
    return projected


def values_step(
    units: Sequence[ReconciledUnit],
    findings: Sequence[Mapping[str, Any]],
    evidence_findings: Sequence[Mapping[str, Any]],
    *,
    evidence_status: str | None,
    complete: bool,
    source: Path,
    work_dir: Path,
    spec: ValueEvidence,
    run: PyrightRun,
    reraise: tuple[type[BaseException], ...] = (),
) -> ValueStepResult:
    """Compute D for the entire run, discarding every proof on any step failure."""

    def failed(reason: str) -> ValueStepResult:
        return ValueStepResult(frozenset(), "failed", reason, {})

    if not complete:
        return failed("run_incomplete")
    if evidence_status != "completed":
        return failed("evidence_step_failed")
    try:
        projected = _project(units, findings, source)
        origins = sql_value_origins.classify(projected, source)
    except reraise:
        raise
    except Exception:
        logger.exception("SQL value classifier failed")
        return failed("classifier_failed")
    try:
        types = sql_value_types.confirm(
            source,
            projected,
            origins,
            work_dir=work_dir,
            run=run,
            timeout_seconds=spec.pyright_timeout_seconds,
        )
    except reraise:
        raise
    except Exception:
        logger.exception("SQL value Pyright evidence failed")
        return failed("pyright_failed")
    try:
        evidence = []
        for finding in evidence_findings:
            region = _region(finding["reported_region"])
            if finding["rule_id"] not in {spec.text_rule, spec.call_rule}:
                continue
            if region is None:
                raise ValueError("SQL evidence has no region")
            evidence.append(
                sql_value_combine.EvidenceResult(
                    str(finding["rule_id"]),
                    str(finding["reported_path"]),
                    region["startLine"],
                    region["startColumn"],
                    region["endLine"],
                    region["endColumn"],
                )
            )
        combined = sql_value_combine.combine(projected, origins, types, evidence)
        proofs = {
            row["unit_id"]: {
                **row,
                "rule": spec.rule,
                "version": spec.version,
                "versions": {
                    "origins": "v2.3",
                    "types": spec.pyright_version,
                    "combine_source_sha256": sql_value_combine.SOURCE_SHA256,
                    "origins_source_sha256": sql_value_origins.SOURCE_SHA256,
                    "types_source_sha256": sql_value_types.SOURCE_SHA256,
                    "evidence": spec.version,
                },
                "query_sha256": dict(spec.queries),
                "pyright_version": spec.pyright_version,
            }
            for row in combined["units"]
            if row["moved"]
        }
        return ValueStepResult(frozenset(proofs), "completed", None, proofs)
    except reraise:
        raise
    except Exception:
        logger.exception("SQL value combination failed")
        return failed("classifier_failed")


def split_bandit_base(
    units: Sequence[ReconciledUnit],
    assessments: Sequence[Mapping[str, Any]],
    result: ValueStepResult,
    *,
    version: str,
) -> list[dict[str, Any]]:
    """Assign lists after scope; keep each unit's disposition, priority and alerts."""
    if version != "bandit-base-list-v1":
        raise ValueError(f"Unknown SQL value list: {version!r}")
    by_id = {unit["unit_id"]: unit for unit in units}
    output = []
    for assessment in assessments:
        row = dict(assessment)
        identity = row["unit_id"]
        unit = by_id[identity]
        if not (unit["path"] or "").endswith(".py"):
            output.append(row)
            continue
        adjudication = {
            **row.get("adjudication", {}),
            "values_step": {
                "status": result.status,
                "reason": result.reason,
            },
        }
        if identity in result.moved:
            adjudication["values"] = result.proofs[identity]
        row["adjudication"] = adjudication
        if row.get("disposition") == "review":
            proven = identity in result.moved
            backed = any(tool.partition("-")[0] in {"bandit", "codeql"} for tool in unit["tools"])
            row["review_list"] = {
                "version": version,
                "list": "reference" if proven or not backed else "review",
                "reason": "values_not_data_proven"
                if proven
                else None
                if backed
                else "semgrep_only",
            }
        output.append(row)
    return output
