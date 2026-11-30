"""Combine SQL value evidence without inspecting source trees or labels.

Port of artifacts/cwe89-r1/g4/combine.py (without the must-keep report).
SHA-256: 63ab399d032aa9b131db2f65521726e45cf1c227f974a37b93f23e878fef060f.
"""

from __future__ import annotations

import posixpath
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

SOURCE_SHA256 = "63ab399d032aa9b131db2f65521726e45cf1c227f974a37b93f23e878fef060f"
SAFE_CLASSES = frozenset({"literal", "numeric", "placeholder", "const_name", "loop_literal"})
TEXT_RULE = "st/cwe-89-py/sql-text-not-data"
CALL_RULE = "st/cwe-89-py/sql-call-not-data"


def index_unique(items: Sequence[Mapping[str, Any]], key: str) -> dict[Any, Any]:
    result: dict[Any, Any] = {}
    for item in items:
        identity = item[key]
        if identity in result:
            raise ValueError(f"duplicate {key}: {identity}")
        result[identity] = item
    return result


def normalized_path(path: str) -> str:
    return posixpath.normpath(path.replace("\\", "/"))


@dataclass(frozen=True)
class EvidenceResult:
    rule_id: str
    path: str
    start_line: int
    start_column: int
    end_line: int
    end_column: int


def results_from_sarif(sarif: Mapping[str, Any]) -> list[EvidenceResult]:
    results = []
    for run in sarif["runs"]:
        for result in run.get("results", []):
            rule = result["ruleId"]
            if rule not in {TEXT_RULE, CALL_RULE}:
                continue
            physical = result["locations"][0]["physicalLocation"]
            uri = urlsplit(physical["artifactLocation"]["uri"])
            if uri.scheme or uri.netloc:
                continue  # The evidence contract uses relative locations.
            path = normalized_path(unquote(uri.path))
            region = physical["region"]
            start = region["startLine"]
            end = region.get("endLine", start)
            if start < 1 or end < start:
                raise ValueError("invalid CodeQL region")
            column = region.get("startColumn", 1)
            results.append(
                EvidenceResult(rule, path, start, column, end, region.get("endColumn", column))
            )
    return results


class _Evidence:
    """Index the supplied evidence using the script's path/rule and line spans."""

    def __init__(self, evidence: Sequence[EvidenceResult]) -> None:
        self.indexed: dict[tuple[str, str], list[tuple[int, int]]] = {}
        for result in evidence:
            if result.rule_id not in {TEXT_RULE, CALL_RULE}:
                continue
            self.indexed.setdefault((normalized_path(result.path), result.rule_id), []).append(
                (result.start_line, result.end_line)
            )

    def prove(self, unit: Mapping[str, Any], alert: Mapping[str, Any]) -> tuple[bool, list[str]]:
        results = self.indexed
        tool = alert["tool"]
        if tool == "codeql":
            return False, ["no_codeql_result"]
        if tool not in {"bandit", "semgrep"}:
            raise ValueError(f"unknown alert tool: {tool}")
        rule = TEXT_RULE if tool == "bandit" else CALL_RULE
        spans = results.get((normalized_path(unit["path"]), rule), [])
        start = alert["region"]["startLine"]
        if tool == "bandit":
            exact = any(first == start for first, _ in spans)
            proven = exact or any(first <= start <= last for first, last in spans)
        else:
            end = alert["region"].get("endLine", start)
            proven = any(start <= first <= end for first, _ in spans)
        return proven, [] if proven else ["no_codeql_result"]


def combine(
    units: Sequence[Mapping[str, Any]],
    origins: Sequence[Mapping[str, Any]],
    pyright: Sequence[Mapping[str, Any]],
    evidence: Sequence[EvidenceResult],
) -> dict[str, Any]:
    """Apply the specified per-alert rule and require every alert per unit."""
    codeql = _Evidence(evidence)
    unit_index = index_unique(units, "unit_id")
    origin_index = index_unique(origins, "unit_id")
    pyright_index = index_unique(pyright, "unit_id")
    if unit_index.keys() != origin_index.keys() or unit_index.keys() != pyright_index.keys():
        raise ValueError("unit IDs do not match across evidence inputs")
    output = []
    by_repository: Counter[str] = Counter()
    source_counts = dict.fromkeys(("C", "A", "P"), 0)
    c_only = 0
    for unit in units:
        identity = unit["unit_id"]
        alerts = index_unique(unit["alerts"], "raw_id")
        a_alerts = index_unique(origin_index[identity]["alerts"], "raw_id")
        p_alerts = index_unique(pyright_index[identity]["alerts"], "raw_id")
        if alerts.keys() != a_alerts.keys() or alerts.keys() != p_alerts.keys():
            raise ValueError(f"alert IDs do not match for unit {identity}")
        decisions = []
        moved = True
        for raw_id, alert in alerts.items():
            a_alert, p_alert = a_alerts[raw_id], p_alerts[raw_id]
            a_values, p_values = a_alert["values"], p_alert["values"]
            if len(a_values) != len(p_values) or any(
                any(a[key] != p[key] for key in ("line", "col", "text"))
                for a, p in zip(a_values, p_values, strict=False)
            ):
                raise ValueError(f"Pyright values do not align for {identity}/{raw_id}")
            delivered = a_alert["delivered"]
            if not isinstance(delivered, bool):
                raise ValueError(f"delivered must be boolean for {identity}/{raw_id}")
            a_reasons = [] if delivered else ["not_delivered"]
            a_reasons.extend(
                dict.fromkeys(
                    f"class:{value['class']}"
                    for value in a_values
                    if value["class"] not in SAFE_CLASSES
                )
            )
            p_reasons = list(
                dict.fromkeys(
                    f"pyright:{value['pyright_type'] or 'unknown'}"
                    for value in p_values
                    if value["confirms"] is not True
                )
            )
            c, c_reasons = codeql.prove(unit, alert)
            a, p = not a_reasons, not p_reasons
            moved = moved and c and delivered and (a or p)
            for source, proven in (("C", c), ("A", a), ("P", p)):
                source_counts[source] += int(proven)
            c_only += int(c and not a and not p)
            decisions.append(
                {
                    "raw_id": raw_id,
                    "C": c,
                    "A": a,
                    "P": p,
                    "delivered": delivered,
                    "why_not": {"C": c_reasons, "A": a_reasons, "P": p_reasons},
                }
            )
        output.append({"unit_id": identity, "moved": moved, "alerts": decisions})
        if moved:
            by_repository[unit["repository"]] += 1
    result = {
        "units": output,
        "totals": {
            "units": len(units),
            "moved": sum(unit["moved"] for unit in output),
            "moved_by_repository": dict(sorted(by_repository.items())),
            "alerts_proven_by_source": source_counts,
            "alerts_proven_by_C_but_neither_A_nor_P": c_only,
        },
    }
    return result
