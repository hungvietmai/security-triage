"""Compare two scans of the same snapshot: what one scan mode adds to another.

The use is the CWE-89 Python scan modes: the standard mode (multi-cwe-v0.12, CodeQL and Semgrep) as
the baseline and the deep-review mode (multi-cwe-v0.13, also Bandit and the B608 link) as the scan.
Nothing here is specific to them: every analysis family and language of either scan is compared.

An alert is identified across the two scans by what the tool reported (tool, rule, path and region),
not by raw IDs or unit keys, which are per scan. A unit of the scan is then:

- **unchanged**: its alerts are exactly the alerts of one baseline unit;
- **merged**: it holds every alert of one baseline unit plus alerts the baseline does not have (a
  new tool's alerts joined an item the reader already had to review);
- **new**: none of its alerts is in the baseline (an item to review only in this mode);
- **regrouped**: anything else (alerts of several baseline units, or part of one).

A baseline unit none of whose alerts appears in the scan is **removed**. The items to review in
addition are the new units, except those outside the scan's declared review scope (disposition
`out_of_scope`, counted apart); merged units add alerts to items that already existed. Every
compared alert names its place in the scan's `/report.sarif` (run and result index), so a merged
item can be traced to the original results; filtering that SARIF on the unit key gives the same
alerts.

When a step that serves a family did not complete in either scan, that family and language are not
`complete`: its counts describe what was stored, and the missing data is listed per step (status,
error and, for a partial step, the files its stored SARIF says the tool could not analyse, when
that SARIF can be read).
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Callable
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.features.findings.models import Finding
from app.features.scans.models import Scan, ToolRun
from app.features.sources.models import SourceSnapshot
from app.features.triage.models import LocationUnit, UnitAssessment, UnitFinding
from app.scanners.sarif import unanalysed_files
from app.workflows.scans import report, service
from app.workflows.scans.exceptions import ScansNotComparable

COMPARISON_VERSION = "scan-comparison-v1"
FINISHED = {"completed", "partial"}
AlertKey = tuple[str, str, str | None, int | None, int | None, int | None, int | None]
ReadObject = Callable[[str], bytes]


def _key(finding: Any, run: ToolRun) -> AlertKey:
    return (
        _tool(run.tool),
        finding.rule_id,
        finding.file_path,
        finding.start_line,
        finding.start_column,
        finding.end_line,
        finding.end_column,
    )


def _tool(name: str) -> str:
    """The tool of a pass: `semgrep-sql-injection` is Semgrep, as when run alone."""
    for tool in ("codeql", "semgrep", "bandit", "eslint"):
        if name == tool or name.startswith(tool + "-"):
            return tool
    return name


def _units(session: Session, scan: Scan) -> dict[tuple[str, str], list[dict[str, Any]]]:
    """(family, language) -> the scan's units, each with its alerts."""
    positions = report.sarif_positions(session, scan)
    # Only the columns an alert needs: the whole row would also decode every raw result's JSON.
    rows = session.execute(
        select(
            LocationUnit,
            Finding.id,
            Finding.rule_id,
            Finding.file_path,
            Finding.start_line,
            Finding.start_column,
            Finding.end_line,
            Finding.end_column,
            Finding.evidence["raw_id"].as_string().label("raw_id"),
            UnitAssessment.disposition,
            UnitAssessment.review_list,
            ToolRun,
        )
        .select_from(LocationUnit)
        .join(UnitFinding, UnitFinding.unit_id == LocationUnit.id)
        .join(Finding, Finding.id == UnitFinding.finding_id)
        .join(ToolRun, ToolRun.id == Finding.tool_run_id)
        # result_filters names the assessment's policy version for a single-profile scan: without
        # this join the query crossed every unit with every assessment of that version in the
        # database (rows grew with the database, and each alert was listed once per assessment).
        .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
        .where(*service.result_filters(scan))
        .order_by(LocationUnit.path, LocationUnit.start_line, LocationUnit.unit_key, Finding.id)
    ).all()
    single = service.scan_family(scan)
    by_unit: dict[uuid.UUID, dict[str, Any]] = {}
    for row in rows:
        unit, finding, run = row[0], row, row[-1]
        entry = by_unit.setdefault(
            unit.id,
            {
                "unit_id": unit.id,
                "unit_key": unit.unit_key,
                "family": unit.analysis_family or single or "unassigned",
                "language": run.language,
                "path": unit.path,
                "start_line": unit.start_line,
                "disposition": row.disposition,
                "review_list": row.review_list,
                "alerts": [],
            },
        )
        position = positions.get(finding.id)
        entry["alerts"].append(
            {
                "key": _key(finding, run),
                "tool": _tool(run.tool),
                "tool_pass": run.tool,
                "rule_id": finding.rule_id,
                "path": finding.file_path,
                "start_line": finding.start_line,
                "start_column": finding.start_column,
                "raw_id": finding.raw_id,
                "sarif_run_index": position[0] if position else None,
                "sarif_result_index": position[1] if position else None,
            }
        )
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for entry in by_unit.values():
        grouped[(entry["family"], entry["language"])].append(entry)
    return grouped


def _steps(scan: Scan, family: str, language: str) -> list[dict[str, Any]]:
    return report.family_steps(scan.config.get("steps") or {}, family, language)


def _unanalysed_files(raw: bytes) -> list[str]:
    return unanalysed_files(raw)


class _StoredFiles:
    """The files a partial step's stored SARIF says were not analysed; read once per comparison.

    A step serves several families, and comparing a scan with itself names each step twice:
    without this cache the same (possibly large) SARIF was fetched and parsed once per family,
    language and role.
    """

    def __init__(self, read_object: ReadObject | None) -> None:
        self.read_object = read_object
        self.files: dict[str, list[str] | None] = {}

    def __call__(self, key: str) -> list[str] | None:
        if self.read_object is None:
            return None
        if key not in self.files:
            try:
                self.files[key] = _unanalysed_files(self.read_object(key))
            except Exception:  # the list is a help to the reader, never a reason to fail
                self.files[key] = None
        return self.files[key]


def _missing(
    session: Session,
    scan: Scan,
    role: str,
    family: str,
    language: str,
    stored: _StoredFiles,
) -> list[dict[str, Any]]:
    """Every step of the family that did not complete, with what is known about the missing data."""
    runs = {
        run.tool: run
        for run in session.scalars(
            select(ToolRun).where(ToolRun.scan_id == scan.id, ToolRun.language == language)
        )
    }
    missing = []
    for step in _steps(scan, family, language):
        if step["status"] == "completed":
            continue
        run = runs.get(step["name"])
        entry: dict[str, Any] = {
            "scan": role,
            "step": step["name"],
            "kind": step["kind"],
            "status": step["status"],
            "error": run.error_message if run is not None else None,
            "unanalysed_files": None,
        }
        if step["status"] == "partial":
            entry["meaning"] = (
                "the tool ran but did not analyse everything; its alerts may be incomplete"
            )
            if run is not None and run.result_key:
                entry["unanalysed_files"] = stored(run.result_key)
        else:
            entry["meaning"] = "the step gave no data: its alerts are missing from this scan"
        missing.append(entry)
    return missing


def _classify(
    scan_units: list[dict[str, Any]], baseline_units: list[dict[str, Any]]
) -> dict[str, Any]:
    baseline_sets = {frozenset(a["key"] for a in u["alerts"]): u for u in baseline_units}
    baseline_keys = {a["key"] for u in baseline_units for a in u["alerts"]}
    buckets: dict[str, list[dict[str, Any]]] = {
        "unchanged": [],
        "merged": [],
        "new": [],
        "regrouped": [],
    }
    for unit in scan_units:
        keys = frozenset(a["key"] for a in unit["alerts"])
        old = frozenset(k for k in keys if k in baseline_keys)
        for alert in unit["alerts"]:
            alert["in_baseline"] = alert["key"] in baseline_keys
        if not old:
            buckets["new"].append(unit)
        elif old == keys and keys in baseline_sets:
            buckets["unchanged"].append(unit)
        elif old in baseline_sets:
            unit["baseline_unit_key"] = baseline_sets[old]["unit_key"]
            buckets["merged"].append(unit)
        else:
            buckets["regrouped"].append(unit)
    scan_keys = {a["key"] for u in scan_units for a in u["alerts"]}
    removed = [u for u in baseline_units if not any(a["key"] in scan_keys for a in u["alerts"])]
    return {**buckets, "removed": removed}


def _public(unit: dict[str, Any]) -> dict[str, Any]:
    return {
        "unit_id": unit["unit_id"],
        "unit_key": unit["unit_key"],
        "baseline_unit_key": unit.get("baseline_unit_key"),
        "path": unit["path"],
        "start_line": unit["start_line"],
        "tools": sorted({a["tool"] for a in unit["alerts"]}),
        "disposition": unit["disposition"],
        "review_list": unit["review_list"],
        "alerts": [{k: v for k, v in a.items() if k != "key"} for a in unit["alerts"]],
    }


def _assessed(scan: Scan) -> set[tuple[str, str]]:
    """Every (family, language) the scan assessed, whether or not it has units.

    A family with no unit in either scan still gets a row, so that a step of it that did not
    complete is reported as missing data instead of disappearing with the empty family.
    """
    pairs = set(service.family_members(scan))
    single = service.scan_family(scan)
    if single is not None:
        pairs |= {(single, language) for language in scan.config.get("steps") or {}}
    return pairs


def compare_scans(
    session: Session, scan: Scan, baseline: Scan, *, read_object: ReadObject | None = None
) -> dict[str, Any]:
    """What `scan` reports beyond `baseline`, per analysis family and language."""
    if scan.status not in FINISHED or baseline.status not in FINISHED:
        raise ScansNotComparable("Both scans must have finished (completed or partial)")
    mine = session.get_one(SourceSnapshot, scan.snapshot_id)
    theirs = session.get_one(SourceSnapshot, baseline.snapshot_id)
    if mine.sha256 is None or mine.sha256 != theirs.sha256:
        raise ScansNotComparable("The scans read different snapshots (archive SHA-256 differs)")
    scan_units = _units(session, scan)
    baseline_units = scan_units if baseline.id == scan.id else _units(session, baseline)
    stored = _StoredFiles(read_object)
    members, baseline_members = service.family_members(scan), service.family_members(baseline)
    families = []
    pairs = set(scan_units) | set(baseline_units) | _assessed(scan) | _assessed(baseline)
    for family, language in sorted(pairs):
        ours, base = (
            scan_units.get((family, language), []),
            baseline_units.get((family, language), []),
        )
        buckets = _classify(ours, base)
        missing = _missing(session, scan, "scan", family, language, stored) + _missing(
            session, baseline, "baseline", family, language, stored
        )
        new_alerts = [a for u in ours for a in u["alerts"] if not a["in_baseline"]]
        families.append(
            {
                "family": family,
                "language": language,
                "scan_member": (members.get((family, language)) or {}).get("profile_id"),
                "baseline_member": (baseline_members.get((family, language)) or {}).get(
                    "profile_id"
                ),
                "scan_steps": _steps(scan, family, language),
                "baseline_steps": _steps(baseline, family, language),
                "complete": not missing,
                "missing": missing,
                "baseline_units": len(base),
                "scan_units": len(ours),
                "unchanged": len(buckets["unchanged"]),
                "merged": [_public(u) for u in buckets["merged"]],
                "new": [_public(u) for u in buckets["new"]],
                "regrouped": [_public(u) for u in buckets["regrouped"]],
                "removed": [_public(u) for u in buckets["removed"]],
                "new_alerts": len(new_alerts),
                "new_alerts_in_merged": sum(
                    1 for u in buckets["merged"] for a in u["alerts"] if not a["in_baseline"]
                ),
                "new_alerts_in_new_units": sum(len(u["alerts"]) for u in buckets["new"]),
                # A new unit outside the scan's declared review scope is stored, not reviewed.
                # A new reference unit is on the reference list: not an item to review either.
                "extra_review_items": sum(
                    u["disposition"] != "out_of_scope" and u["review_list"] != "reference"
                    for u in buckets["new"]
                ),
                "new_out_of_scope": sum(u["disposition"] == "out_of_scope" for u in buckets["new"]),
                "new_reference": sum(u["review_list"] == "reference" for u in buckets["new"]),
                "invariant_holds": len(ours)
                == len(base) + len(buckets["new"]) - len(buckets["removed"])
                and not buckets["regrouped"],
            }
        )
    return {
        "version": COMPARISON_VERSION,
        "scan_id": scan.id,
        "baseline_id": baseline.id,
        "scan_profile": scan.config.get("profile_id") or scan.config.get("profile"),
        "baseline_profile": baseline.config.get("profile_id") or baseline.config.get("profile"),
        "snapshot_sha256": mine.sha256,
        "families": families,
    }


def object_reader(bucket: str) -> ReadObject:
    """Read a stored artifact (a tool's SARIF) from the object store."""
    from app.core.storage import get_s3_client

    client = get_s3_client()

    def read(key: str) -> bytes:
        body: bytes = client.get_object(Bucket=bucket, Key=key)["Body"].read()
        return body

    return read
