"""Proof that a located Python process call runs a constant argument list (rule G8); no I/O.

The proof is about one located call, on its exact span: the argument list is a list or tuple
written at the call, every element is one string literal (adjacent literals included) or
`sys.executable` with `sys` the standard module, and no other argument can change what runs.
It is the project's half of rule G8; Semgrep's evidence rules confirm each element on their
own (`argv_evidence_index`), so a filter never rests on this parser alone.

What the proof assumes is recorded with it (assumption A1 of the profile): the runtime, the
executable search path and the environment are trusted, as for rule G2.
"""

from __future__ import annotations

import ast
import hashlib
from collections.abc import Mapping, Sequence
from typing import Any

from app.triage.keyword_values import REASON as _KEYWORD_VALUE_REASON
from app.triage.keyword_values import inert_text
from app.triage.reconcile import _region, normalized_path
from app.triage.types import SinkRecord, Span

ARGV_PROOF_VERSION = "constant_argv_v1"
ASSUMPTION_A1 = "trusted runtime, executable search path and environment (A1)"

# Calls whose first argument (or `args=`) is the program and its arguments.
ARGV_SINKS = frozenset(
    {
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.Popen",
    }
)
# Keywords that cannot change the program or its arguments. `env`, `executable`,
# `preexec_fn` and `**kwargs` can, so a call that passes any of them is not proven.
_INERT_KEYWORDS = frozenset(
    {
        "stdin",
        "stdout",
        "stderr",
        "capture_output",
        "text",
        "universal_newlines",
        "check",
        "cwd",
        "timeout",
        "encoding",
        "errors",
        "bufsize",
        "close_fds",
        "start_new_session",
        "input",
    }
)

Location = tuple[str | None, tuple[int, int, int, int]]


def _corners(span: Span) -> tuple[int, int, int, int]:
    return span["startLine"], span["startColumn"], span["endLine"], span["endColumn"]


def _sys_is_the_module(tree: ast.Module) -> bool:
    """True when `sys` is bound only by a top-level `import sys` in this module."""
    imported = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                if bound != "sys":
                    continue
                if alias.name != "sys" or node not in tree.body:
                    return False
                imported = True
        elif isinstance(node, ast.ImportFrom):
            if any((alias.asname or alias.name) == "sys" for alias in node.names):
                return False
        elif isinstance(node, ast.Name) and node.id == "sys" and isinstance(node.ctx, ast.Store):
            return False
        elif isinstance(node, ast.arg) and node.arg == "sys":
            return False
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == "sys":
                return False
        elif isinstance(node, (ast.Global, ast.Nonlocal)) and "sys" in node.names:
            return False
    return imported


def _element(node: ast.expr) -> str | None:
    """'literal' or 'sys.executable' for a constant element, otherwise None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return "literal"
    if (
        isinstance(node, ast.Attribute)
        and node.attr == "executable"
        and isinstance(node.value, ast.Name)
        and node.value.id == "sys"
    ):
        return "sys.executable"
    return None


def constant_argv_proof(
    sink: SinkRecord | None, source: str | None, tree: ast.Module | None = None
) -> tuple[dict[str, Any] | None, str]:
    """(proof, "") when the located call runs a constant argument list, else (None, why not)."""
    if sink is None or source is None:
        return None, "call_not_located"
    if sink["sink_kind"] not in ARGV_SINKS:
        return None, "not_an_argument_list_call"
    commands = [
        a
        for a in sink["args"]
        if a["position"] == 0 or (a["position"] is None and a["keyword"] == "args")
    ]
    if len(commands) != 1:
        return None, "command_argument_not_unique"
    command = commands[0]
    if command["value_kind"] not in {"list", "tuple"}:
        return None, "command_not_a_list_display"
    for argument in sink["args"]:
        if argument is command:
            continue
        if argument["position"] is not None:
            return None, "extra_positional_argument"
        keyword = argument["keyword"]
        if keyword == "shell":
            if argument["literal_bool"] is None:
                return None, "shell_not_a_literal"
        elif keyword not in _INERT_KEYWORDS:
            return None, "keyword_can_change_the_command"
        elif not inert_text(str(argument["text"])):
            return None, _KEYWORD_VALUE_REASON
    lines = source.splitlines(keepends=True)
    span = sink["span"]
    segment = "".join(lines[span["startLine"] - 1 : span["endLine"]])
    if not segment.isascii():
        # Semgrep and Python count columns differently on such lines.
        return None, "non_ascii_call"
    try:
        display = ast.parse(command["text"], mode="eval").body
    except SyntaxError:
        return None, "command_text_unparsable"
    if not isinstance(display, (ast.List, ast.Tuple)) or not display.elts:
        return None, "command_not_a_list_display"
    kinds = [_element(item) for item in display.elts]
    if any(kind is None for kind in kinds):
        return None, "element_not_constant"
    if "sys.executable" in kinds:
        try:
            module = tree if tree is not None else ast.parse(source)
        except SyntaxError:
            return None, "source_unparsable"
        if not _sys_is_the_module(module):
            return None, "sys_not_the_standard_module"
    items = command.get("sequence_items") or []
    if len(items) != len(display.elts):
        return None, "element_spans_unavailable"
    elements = [
        {
            "span": dict(item),
            "kind": kind,
            "text": ast.get_source_segment(command["text"], node) or "",
        }
        for item, kind, node in zip(items, kinds, display.elts, strict=True)
    ]
    shell = next((a["literal_bool"] for a in sink["args"] if a["keyword"] == "shell"), None)
    return {
        "id": ARGV_PROOF_VERSION,
        "sink_kind": sink["sink_kind"],
        "sink_span": dict(span),
        "source_sha256": hashlib.sha256(segment.encode()).hexdigest(),
        "elements": elements,
        "program": elements[0]["text"],
        "program_literal": kinds[0] == "literal",
        "shell": shell,
        "assumptions": ASSUMPTION_A1,
    }, ""


def constant_argv_proofs(
    sinks: Sequence[SinkRecord], sources: Mapping[str, str]
) -> dict[tuple[str, str, tuple[int, int, int, int]], dict[str, Any]]:
    """Every located call's proof or reason, keyed by (path, sink kind, call corners)."""
    trees: dict[str, ast.Module | None] = {}
    found: dict[tuple[str, str, tuple[int, int, int, int]], dict[str, Any]] = {}
    for sink in sinks:
        path = sink["path"]
        source = sources.get(path)
        if source is not None and path not in trees:
            try:
                trees[path] = ast.parse(source)
            except (SyntaxError, ValueError, RecursionError):
                trees[path] = None
        proof, why = constant_argv_proof(sink, source, trees.get(path))
        key = (path, sink["sink_kind"], _corners(sink["span"]))
        found[key] = proof if proof is not None else {"id": None, "not_proven": why}
    return found


def argv_evidence_index(
    findings: Sequence[Mapping[str, Any]], *, element_rule: str, constant_rule: str
) -> dict[str, set[Location]]:
    """Element locations Semgrep's control rule and its constant-element rule report.

    Semgrep prefixes a rule ID with the path of its staged file, so rules match by suffix.
    """
    index: dict[str, set[Location]] = {"elements": set(), "constant": set()}
    for finding in findings:
        span = _region(finding.get("reported_region"))
        if span is None:
            continue
        location = (normalized_path(finding.get("reported_path")), _corners(span))
        rule = str(finding.get("rule_id") or "").rsplit(".", 1)[-1]
        if rule == element_rule:
            index["elements"].add(location)
        elif rule == constant_rule:
            index["constant"].add(location)
    return index


def semgrep_confirms(
    proof: Mapping[str, Any], path: str, index: Mapping[str, set[Location]]
) -> tuple[bool, str]:
    """(True, "") when Semgrep reports exactly the proof's elements, each as constant."""
    call = proof["sink_span"]
    lo, hi = call["startLine"], call["endLine"]
    wanted = {(normalized_path(path), _corners(e["span"])) for e in proof["elements"]}
    seen = {
        location
        for location in index["elements"]
        if location[0] == normalized_path(path) and lo <= location[1][0] and location[1][2] <= hi
    }
    if not wanted <= seen:
        return False, "semgrep_did_not_enumerate_every_element"
    if not wanted <= index["constant"]:
        return False, "semgrep_did_not_confirm_every_element"
    return True, ""
