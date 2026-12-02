"""Pure reconciliation of normalized findings to canonical sink units."""

from __future__ import annotations

import hashlib
import json
import re
from bisect import bisect_right
from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Literal, NotRequired, TypedDict, cast

from app.triage.source import SourceLines
from app.triage.types import SinkRecord, Span

MappingStatus = Literal[
    "mapped",
    "unmapped",
    "role_unresolved",
    "column_encoding_requires_review",
]
MappingMethod = Literal["explicit_link", "containment", "exact_span"]
ShellState = Literal["absent", "true", "false", "unresolved"]

RECONCILIATION_VERSION = "reconcile-v0.1"


class UnitMapping(TypedDict):
    raw_id: str
    tool: str
    mapping_status: MappingStatus
    mapping_method: MappingMethod | None


class ReconciledUnit(TypedDict):
    unit_id: str
    snapshot_sha256: str
    path: str | None
    sink_span: Span | None
    reported_region: dict[str, object] | None
    argument_role: str | None
    sink_kind: str | None
    callee: str | None
    mapping_status: MappingStatus
    raw_finding_ids: list[str]
    tools: list[str]
    mappings: list[UnitMapping]
    # The call's arguments could not be split with certainty: no argument-based proof applies.
    arguments_unknown: NotRequired[bool]


SHELL_COMMAND_KINDS = {
    "child_process.exec",
    "child_process.execSync",
    "shelljs.exec",
    "os.system",
    "os.popen",
    "asyncio.create_subprocess_shell",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
}
_JS_PROCESS_KINDS = {
    "child_process.spawn",
    "child_process.spawnSync",
    "child_process.execFile",
    "child_process.execFileSync",
    "child_process.fork",
}
_SHELL_LINK = re.compile(r"\[shell command\]\((\d+)\)")


def _dictionary(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        return {}
    return {
        key: item for key, item in cast(dict[object, object], value).items() if isinstance(key, str)
    }


def _objects(value: object) -> list[dict[str, object]]:
    if not isinstance(value, list):
        return []
    return [_dictionary(item) for item in cast(list[object], value) if isinstance(item, dict)]


def _integer(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _region(value: object) -> Span | None:
    raw = _dictionary(value)
    start_line = _integer(raw.get("startLine"))
    if start_line is None:
        return None
    start_column = _integer(raw.get("startColumn")) or 1
    end_line = _integer(raw.get("endLine")) or start_line
    end_column = _integer(raw.get("endColumn")) or start_column
    return {
        "startLine": start_line,
        "startColumn": start_column,
        "endLine": end_line,
        "endColumn": end_column,
    }


def _point(span: Span, *, end: bool) -> tuple[int, int]:
    if end:
        return span["endLine"], span["endColumn"]
    return span["startLine"], span["startColumn"]


def contains(outer: Span, inner: Span, *, strict: bool = False) -> bool:
    inside = _point(outer, end=False) <= _point(inner, end=False) and _point(
        inner, end=True
    ) <= _point(outer, end=True)
    return inside and (not strict or outer != inner)


def _canonical_id(identity: Mapping[str, object]) -> str:
    encoded = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def normalized_path(value: object) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    normalized = value.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def _innermost(sinks: Sequence[SinkRecord]) -> SinkRecord | None:
    candidates = [
        sink
        for sink in sinks
        if all(sink is other or contains(other["span"], sink["span"]) for other in sinks)
    ]
    return candidates[0] if len(candidates) == 1 else None


def _relevant_lines(span: Span) -> range:
    return range(span["startLine"], span["endLine"] + 1)


def _column_requires_review(
    path: str,
    evidence: Span,
    sink: SinkRecord,
    sources: Mapping[str, str],
    source_lines: SourceLines,
) -> bool:
    """Return True when column-based matching cannot be validated safely."""
    source = sources.get(path)
    if source is None:
        return True
    lines = source_lines.get(source)
    line_numbers = set(_relevant_lines(evidence)) | set(_relevant_lines(sink["span"]))
    for line_number in line_numbers:
        if not 1 <= line_number <= len(lines):
            return True
        if not lines[line_number - 1].isascii():
            return True
    return False


_JS_SHELL_LITERAL = re.compile(
    r"(?:^|[,{]\s*)(?:shell|'shell'|\"shell\")\s*:\s*(true|false)(?:\s*[,}]|$)"
)
_JS_SHELL_PRESENT = re.compile(r"(?:^|[,{]\s*)(?:shell|'shell'|\"shell\")(?:\s*:|\s*[,}])")


def shell_state(sink: SinkRecord) -> ShellState:
    states: set[ShellState] = set()
    for argument in sink["args"]:
        if argument["keyword"] == "shell":
            if argument["literal_bool"] is True:
                states.add("true")
            elif argument["literal_bool"] is False:
                states.add("false")
            else:
                states.add("unresolved")
            continue
        if argument["value_kind"] != "dict":
            continue
        literal = _JS_SHELL_LITERAL.search(argument["text"])
        if literal is not None:
            states.add("true" if literal.group(1) == "true" else "false")
        elif _JS_SHELL_PRESENT.search(argument["text"]):
            states.add("unresolved")

    if not states:
        return "absent"
    if len(states) == 1:
        return next(iter(states))
    return "unresolved"


def _argument_for_evidence(sink: SinkRecord, evidence: Span) -> int | None:
    positions = {
        argument["position"]
        for argument in sink["args"]
        if argument["position"] is not None and contains(argument["span"], evidence)
    }
    return positions.pop() if len(positions) == 1 else None


def _sequence_item_for_evidence(
    sink: SinkRecord,
    evidence: Span,
    *,
    argument_position: int,
) -> int | None:
    argument = next(
        (item for item in sink["args"] if item["position"] == argument_position),
        None,
    )
    if argument is None:
        return None
    matches = [
        index
        for index, span in enumerate(argument.get("sequence_items", []))
        if contains(span, evidence)
    ]
    return matches[0] if len(matches) == 1 else None


def argument_role(sink: SinkRecord, evidence: Span) -> str | None:
    kind = sink["sink_kind"]
    if kind in SHELL_COMMAND_KINDS:
        return "shell_command"

    if kind in _JS_PROCESS_KINDS:
        state = shell_state(sink) if kind != "child_process.fork" else "absent"
        if state == "true":
            return "shell_command"
        if state == "unresolved":
            return None
        position = _argument_for_evidence(sink, evidence)
        if position == 0:
            return "executable"
        if position == 1:
            return "argument_list"
        return None

    if kind.startswith("subprocess."):
        state = shell_state(sink)
        if state == "true":
            return "shell_command"
        if state == "unresolved":
            return None

        position = _argument_for_evidence(sink, evidence)
        if position != 0:
            return None
        first = next(
            (arg for arg in sink["args"] if arg["position"] == 0),
            None,
        )
        if first is None:
            return None
        if first["value_kind"] in {"list", "tuple"}:
            item = _sequence_item_for_evidence(sink, evidence, argument_position=0)
            if item == 0:
                return "executable"
            if item is not None and item > 0:
                return "argument_list"
            return None
        return "executable"

    if kind == "asyncio.create_subprocess_exec":
        position = _argument_for_evidence(sink, evidence)
        if position == 0:
            return "executable"
        if position is not None and position > 0:
            return "argument_list"
        return None

    if kind == "pty.spawn":
        if _argument_for_evidence(sink, evidence) != 0:
            return None
        item = _sequence_item_for_evidence(sink, evidence, argument_position=0)
        if item == 0:
            return "executable"
        if item is not None and item > 0:
            return "argument_list"
        return None

    if kind.startswith("os.spawn"):
        position = _argument_for_evidence(sink, evidence)
        if position == 1:
            return "executable"
        if position is not None and position > 1:
            return "argument_list"
        return None

    if kind.startswith("os.exec"):
        position = _argument_for_evidence(sink, evidence)
        if position == 0:
            return "executable"
        if position is not None and position > 0:
            return "argument_list"
    return None


def _related_shell_location(finding: Mapping[str, object]) -> tuple[str, Span] | None:
    message = finding.get("message")
    if not isinstance(message, str):
        return None
    identifiers = {int(match) for match in _SHELL_LINK.findall(message)}
    if len(identifiers) != 1:
        return None
    target_id = next(iter(identifiers))
    raw_result = _dictionary(finding.get("raw_result"))
    matches: list[tuple[str, Span]] = []
    for related in _objects(raw_result.get("relatedLocations")):
        if _integer(related.get("id")) != target_id:
            continue
        physical = _dictionary(related.get("physicalLocation"))
        artifact = _dictionary(physical.get("artifactLocation"))
        path = normalized_path(artifact.get("uri"))
        region = _region(physical.get("region"))
        if path is not None and region is not None:
            matches.append((path, region))
    return matches[0] if len(matches) == 1 else None


def _mapped_unit(
    finding: Mapping[str, object],
    sink: SinkRecord,
    evidence: Span,
    *,
    method: MappingMethod,
    sources: Mapping[str, str],
    source_lines: SourceLines,
) -> ReconciledUnit:
    snapshot = str(finding.get("snapshot_sha256") or "")
    path = normalized_path(sink["path"])
    assert path is not None
    raw_id = str(finding.get("raw_id") or "")
    tool = str(finding.get("tool") or "")
    if _column_requires_review(path, evidence, sink, sources, source_lines):
        return _fallback_unit(
            finding,
            mapping_status="column_encoding_requires_review",
            method=None,
        )

    role = argument_role(sink, evidence)
    status: MappingStatus = "mapped" if role is not None else "role_unresolved"
    identity: dict[str, object] = {
        "snapshot_sha256": snapshot,
        "path": path,
        "sink_span": sink["span"],
        "argument_role": role,
    }
    unit: ReconciledUnit = {
        "unit_id": _canonical_id(identity),
        "snapshot_sha256": snapshot,
        "path": path,
        "sink_span": sink["span"],
        "reported_region": None,
        "argument_role": role,
        "sink_kind": sink["sink_kind"],
        "callee": sink["callee"],
        "mapping_status": status,
        "raw_finding_ids": [raw_id],
        "tools": [tool],
        "mappings": [
            {
                "raw_id": raw_id,
                "tool": tool,
                "mapping_status": status,
                "mapping_method": method,
            }
        ],
    }
    if sink.get("arguments_unknown"):
        unit["arguments_unknown"] = True
    return unit


def _fallback_unit(
    finding: Mapping[str, object],
    *,
    mapping_status: MappingStatus = "unmapped",
    method: MappingMethod | None = None,
) -> ReconciledUnit:
    snapshot = str(finding.get("snapshot_sha256") or "")
    path = normalized_path(finding.get("reported_path"))
    raw_region = _dictionary(finding.get("reported_region"))
    raw_id = str(finding.get("raw_id") or "")
    tool = str(finding.get("tool") or "")
    identity: dict[str, object] = {
        "snapshot_sha256": snapshot,
        "path": path,
        "reported_region": raw_region,
    }
    if path is None or _region(raw_region) is None:
        identity["raw_id"] = raw_id
    return {
        "unit_id": _canonical_id(identity),
        "snapshot_sha256": snapshot,
        "path": path,
        "sink_span": None,
        "reported_region": raw_region,
        "argument_role": None,
        "sink_kind": None,
        "callee": None,
        "mapping_status": mapping_status,
        "raw_finding_ids": [raw_id],
        "tools": [tool],
        "mappings": [
            {
                "raw_id": raw_id,
                "tool": tool,
                "mapping_status": mapping_status,
                "mapping_method": method,
            }
        ],
    }


class _SinkIndex:
    """Find overlapping sinks without inspecting earlier, disjoint calls in the file."""

    def __init__(self, sinks: Sequence[SinkRecord]) -> None:
        self.sinks = sorted(sinks, key=lambda sink: _point(sink["span"], end=False))
        self.starts = [_point(sink["span"], end=False) for sink in self.sinks]
        self.ends: list[tuple[int, int]] = []
        maximum = (0, 0)
        for sink in self.sinks:
            maximum = max(maximum, _point(sink["span"], end=True))
            self.ends.append(maximum)

    def candidates(self, region: Span) -> list[SinkRecord]:
        point = _point(region, end=False)
        index = bisect_right(self.starts, point) - 1
        matches = []
        while index >= 0 and self.ends[index] >= point:
            sink = self.sinks[index]
            if _point(sink["span"], end=True) >= point:
                matches.append(sink)
            index -= 1
        return matches


def _candidates(
    indexes: Mapping[str | None, _SinkIndex], path: str, region: Span
) -> list[SinkRecord]:
    index = indexes.get(path)
    return index.candidates(region) if index is not None else []


def _match_one(
    finding: Mapping[str, object],
    sinks_by_path: Mapping[str | None, _SinkIndex],
    sources: Mapping[str, str],
    source_lines: SourceLines,
) -> ReconciledUnit:
    related = _related_shell_location(finding)
    if related is not None:
        related_path, related_region = related
        related_sinks = [
            sink
            for sink in _candidates(sinks_by_path, related_path, related_region)
            if contains(sink["span"], related_region)
        ]
        selected = _innermost(related_sinks)
        if selected is not None:
            return _mapped_unit(
                finding,
                selected,
                related_region,
                method="explicit_link",
                sources=sources,
                source_lines=source_lines,
            )

    path = normalized_path(finding.get("reported_path"))
    primary = _region(finding.get("reported_region"))
    if path is None or primary is None:
        return _fallback_unit(finding)

    same_path = _candidates(sinks_by_path, path, primary)
    containing = [sink for sink in same_path if contains(sink["span"], primary, strict=True)]
    selected = _innermost(containing)
    if selected is not None:
        return _mapped_unit(
            finding,
            selected,
            primary,
            method="containment",
            sources=sources,
            source_lines=source_lines,
        )

    exact = [sink for sink in same_path if sink["span"] == primary]
    if len(exact) == 1:
        return _mapped_unit(
            finding,
            exact[0],
            primary,
            method="exact_span",
            sources=sources,
            source_lines=source_lines,
        )
    return _fallback_unit(finding)


def reconcile_findings(
    findings: Sequence[Mapping[str, object]],
    sinks: Sequence[SinkRecord],
    sources: Mapping[str, str],
) -> list[ReconciledUnit]:
    """Map raw findings to deterministic canonical units without side effects."""
    sinks_by_path: dict[str | None, list[SinkRecord]] = defaultdict(list)
    for sink in sinks:
        sinks_by_path[normalized_path(sink["path"])].append(sink)
    indexes = {path: _SinkIndex(records) for path, records in sinks_by_path.items()}
    source_lines = SourceLines()
    by_id: dict[str, ReconciledUnit] = {}
    for finding in findings:
        unit = _match_one(finding, indexes, sources, source_lines)
        existing = by_id.get(unit["unit_id"])
        if existing is None:
            by_id[unit["unit_id"]] = unit
            continue
        existing["raw_finding_ids"].extend(unit["raw_finding_ids"])
        existing["tools"].extend(unit["tools"])
        existing["mappings"].extend(unit["mappings"])

    # Sort each completed group once; sorting growing groups on every merge is quadratic.
    for unit in by_id.values():
        unit["raw_finding_ids"] = sorted(set(unit["raw_finding_ids"]))
        unit["tools"] = sorted(set(unit["tools"]))
        unit["mappings"].sort(key=lambda item: (item["tool"], item["raw_id"]))

    return sorted(
        by_id.values(),
        key=lambda unit: (
            unit["path"] or "",
            unit["sink_span"]["startLine"] if unit["sink_span"] is not None else 0,
            unit["sink_span"]["startColumn"] if unit["sink_span"] is not None else 0,
            unit["argument_role"] or "",
            unit["unit_id"],
        ),
    )
