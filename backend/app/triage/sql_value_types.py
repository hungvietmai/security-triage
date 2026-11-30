"""Collect Pyright evidence for v2.3 values without executing source trees.

Port of artifacts/cwe89-r1/g4/pyright_types.py.
SHA-256: 20daf2a3b90814d35804f2c5164f81d40ee2691499f9bb1717ce74f3e807f8f1.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from subprocess import SubprocessError
from typing import Any, cast

SOURCE_SHA256 = "20daf2a3b90814d35804f2c5164f81d40ee2691499f9bb1717ce74f3e807f8f1"
PyrightRun = Callable[[list[str], Path, int], tuple[int, str]]


class PyrightFailed(RuntimeError):
    """Pyright could not supply readable evidence for this run."""


def invoke(run: PyrightRun, argv: list[str], cwd: Path, timeout: int) -> tuple[int, str]:
    try:
        return run(argv, cwd, timeout)
    except (OSError, TimeoutError, SubprocessError, UnicodeError) as error:
        raise PyrightFailed(f"Pyright failed: {error}") from error


VERSION = "1.1.414"
TIMEOUT = 600
CONFIG = {
    "typeCheckingMode": "basic",
    "pythonVersion": "3.12",
    "reportMissingImports": False,
    "reportMissingModuleSource": False,
    "useLibraryCodeForTypes": False,
}


def split_type(text: str, separator: str) -> list[str]:
    """Split only outside brackets and quoted literal contents."""
    parts: list[str] = []
    stack: list[str] = []
    quote = None
    escaped = False
    start = 0
    for index, char in enumerate(text):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char in "([":
            stack.append(char)
        elif char in ")]":
            if not stack or stack.pop() != {")": "(", "]": "["}[char]:
                raise ValueError("unbalanced type")
        elif char == separator and not stack:
            parts.append(text[start:index].strip())
            start = index + 1
    if quote or stack:
        raise ValueError("unbalanced type")
    return parts + [text[start:].strip()]


def confirms_type(text: str | None, *, literals_only: bool = False) -> bool:
    if not text:
        return False
    text = text.strip()
    try:
        # Remove only parentheses enclosing the entire type.
        while text.startswith("(") and text.endswith(")"):
            inner = text[1:-1].strip()
            try:
                split_type(inner, "|")
            except ValueError:
                break
            text = inner
        members = split_type(text, "|")
        if len(members) > 1:
            return all(confirms_type(member, literals_only=True) for member in members)
        if text in {"int", "float", "bool", "LiteralString"}:
            return not literals_only
        if not text.startswith("Literal[") or not text.endswith("]"):
            return False
        literals = split_type(text[len("Literal[") : -1], ",")
        return all(type(ast.literal_eval(item)) in {str, int, bool} for item in literals)
    except (ValueError, SyntaxError, TypeError, RecursionError):
        return False


def span(node: ast.AST) -> tuple[int, int, int, int] | None:
    if not hasattr(node, "end_lineno") or node.end_lineno is None:
        return None
    return (
        cast(Any, node).lineno,
        cast(Any, node).col_offset,
        node.end_lineno,
        cast(Any, node).end_col_offset,
    )


def insertion(tree: ast.AST, source: str, value: Mapping[str, Any]) -> tuple[int | None, str, str]:
    """Find the enclosing statement, retaining lexical scope and indentation."""
    target = tuple(value[key] for key in ("line", "col", "end_line", "end_col"))
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    matches = [
        node for node in ast.walk(tree) if isinstance(node, ast.expr) and span(node) == target
    ]
    if not matches:
        return None, "", "no_probe: value span is not an expression"
    node = matches[0]
    chain: list[ast.AST] = [node]
    while chain[-1] in parents:
        chain.append(parents[chain[-1]])
    for child, parent in zip(chain, chain[1:], strict=False):
        if isinstance(
            parent, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.comprehension)
        ):
            return None, "", "no_probe: comprehension"
        if isinstance(parent, ast.Lambda):
            return None, "", "no_probe: lambda"
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if child in parent.decorator_list:
                return None, "", "no_probe: decorator"
        if isinstance(parent, ast.arguments) and child in [*parent.defaults, *parent.kw_defaults]:
            return None, "", "no_probe: default argument"
        if isinstance(parent, ast.ClassDef) and child in [*parent.bases, *parent.keywords]:
            return None, "", "no_probe: class base list"
    for ancestor in chain:
        if isinstance(ancestor, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return None, "", "no_probe: comprehension"
        if isinstance(ancestor, ast.Lambda):
            return None, "", "no_probe: lambda"
    # The first statement in the parent chain is the innermost containing one.
    # Insert before its first line, even when the value is inside a multi-line string.
    statement = next((ancestor for ancestor in chain if isinstance(ancestor, ast.stmt)), None)
    if statement is None:
        return None, "", "no_probe: no containing statement"
    line = source.splitlines(keepends=True)[statement.lineno - 1]
    prefix = line.encode("utf-8")[: statement.col_offset].decode("utf-8")
    if prefix.strip():
        return None, "", "no_probe: statement shares a line or is an inline suite"
    if line.lstrip().startswith("elif "):
        return None, "", "no_probe: elif header cannot accept a preceding statement"
    if value["text"].strip() != (ast.get_source_segment(source, node) or "").strip():
        return None, "", "no_probe: value text does not match its span"
    return statement.lineno, prefix, ""


def source_path(
    repo: Path,
    root: Path,
    unit: Mapping[str, Any],
    alert: Mapping[str, Any],
    value: Mapping[str, Any],
) -> Path:
    """Values inherit their file from the alert, then the unit's path."""
    name = (
        value.get("file")
        or value.get("path")
        or alert.get("file")
        or alert.get("path")
        or unit["path"]
    )
    path = Path(name)
    candidates = [path] if path.is_absolute() else [root / path, repo / path]
    found = set()
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved.is_relative_to(root) and resolved.suffix == ".py" and resolved.is_file():
            found.add(resolved)
    if len(found) != 1:
        raise ValueError(f"source path is missing, ambiguous, or outside source_root: {name}")
    return found.pop().relative_to(root)


def check_version(run: PyrightRun, work_dir: Path, timeout_seconds: int) -> None:
    code, stdout = invoke(run, ["pyright", "--version"], work_dir, timeout_seconds)
    if code != 0 or stdout.strip() != f"pyright {VERSION}":
        raise PyrightFailed(f"expected pyright {VERSION}; got {stdout.strip()!r}")


def mirror_python(root: Path, mirror: Path) -> None:
    for directory, directories, files in os.walk(root, followlinks=False):
        directories[:] = [
            name
            for name in directories
            if not (Path(directory) / name).is_symlink()
            and (Path(directory) / name).resolve().is_relative_to(root)
        ]
        for name in files:
            original = Path(directory) / name
            if original.suffix != ".py" or original.is_symlink():
                continue
            if not original.resolve().is_relative_to(root):
                continue
            destination = mirror / original.relative_to(root)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(original, destination)


def analyze_root(
    root: Path,
    files: dict[Path, list[tuple[Mapping[str, Any], dict[str, Any]]]],
    *,
    work_dir: Path,
    run: PyrightRun,
    timeout_seconds: int,
) -> None:
    with tempfile.TemporaryDirectory(prefix="st-pyright-", dir=work_dir) as temporary:
        mirror = Path(temporary)
        mirror_python(root, mirror)
        probes: dict[tuple[Path, int], Any] = {}
        next_id = 0
        for relative, entries in files.items():
            path = mirror / relative
            try:
                source = path.read_text(encoding="utf-8")
                tree = ast.parse(source, filename=str(relative))
            except (SyntaxError, UnicodeError, OSError) as error:
                for _, output in entries:
                    output["note"] = f"no_probe: unparseable file ({type(error).__name__})"
                continue
            insertions: dict[int, list[tuple[int, str, dict[str, Any]]]] = {}
            for value, output in entries:
                line, indent, reason = insertion(tree, source, value)
                if line is None:
                    output["note"] = reason
                    continue
                probe_id = next_id
                next_id += 1
                probe = f"{indent}reveal_type(({value['text']}))  # st-probe {probe_id}\n"
                insertions.setdefault(line, []).append((probe_id, probe, output))
            lines = source.splitlines(keepends=True)
            # Positions always refer to the original file: splice from the bottom.
            for line in sorted(insertions, reverse=True):
                lines[line - 1 : line - 1] = [probe for _, probe, _ in insertions[line]]
            instrumented = "".join(lines)
            try:
                ast.parse(instrumented, filename=str(relative))
            except SyntaxError:
                for _, output in entries:
                    output["note"] = "no_probe: instrumentation would produce invalid syntax"
                continue
            path.write_text(instrumented, encoding="utf-8")
            offset = 0
            for line in sorted(insertions):
                for probe_id, probe, output in insertions[line]:
                    # Pyright ranges are zero-based; information starts on reveal_type.
                    probes[(relative, line - 1 + offset)] = (probe_id, output)
                    output["note"] = "probe has no type"
                    offset += len(probe.splitlines())
        config = {**CONFIG, "include": [path.as_posix() for path in files]}
        config_path = mirror / "pyrightconfig.json"
        config_path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        code, stdout = invoke(
            run, ["pyright", "-p", str(config_path), "--outputjson"], mirror, timeout_seconds
        )
        if code not in (0, 1):
            raise PyrightFailed(f"Pyright failed ({code})")
        try:
            diagnostics = json.loads(stdout)["generalDiagnostics"]
            if not isinstance(diagnostics, list):
                raise ValueError("generalDiagnostics must be a list")
            apply_diagnostics(diagnostics, mirror, probes)
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise PyrightFailed(f"unreadable Pyright output: {error}") from error


def apply_diagnostics(
    diagnostics: list[Any], mirror: Path, probes: dict[tuple[Path, int], Any]
) -> None:
    for diagnostic in diagnostics:
        if diagnostic.get("severity") != "information":
            continue
        file = Path(diagnostic["file"]).resolve()
        if not file.is_relative_to(mirror):
            continue
        key = (file.relative_to(mirror), diagnostic["range"]["start"]["line"])
        if key not in probes:
            continue
        match = re.fullmatch(r'Type of ".*" is "(.*)"', diagnostic["message"], re.DOTALL)
        if match:
            _, output = probes[key]
            inferred = match.group(1)
            output.update(pyright_type=inferred, confirms=confirms_type(inferred), note="")


def confirm(
    root: Path,
    units: Sequence[Mapping[str, Any]],
    origins: Sequence[Mapping[str, Any]],
    *,
    work_dir: Path,
    run: PyrightRun,
    timeout_seconds: int,
) -> list[dict[str, Any]]:
    repo = root.resolve()
    work_dir = work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    check_version(run, work_dir, timeout_seconds)
    units_by_id = {unit["unit_id"]: unit for unit in units}
    groups: dict[Path, dict[Path, list[tuple[Mapping[str, Any], dict[str, Any]]]]] = {}
    results: list[dict[str, Any]] = []
    for origin in origins:
        unit = units_by_id[origin["unit_id"]]
        root = (repo / unit["source_root"]).resolve()
        if not root.is_dir():
            raise ValueError(f"source_root is not a directory: {root}")
        output_unit: dict[str, Any] = {"unit_id": origin["unit_id"], "alerts": []}
        results.append(output_unit)
        for alert in origin["alerts"]:
            output_alert: dict[str, Any] = {"raw_id": alert["raw_id"], "values": []}
            output_unit["alerts"].append(output_alert)
            for value in alert["values"]:
                output: dict[str, Any] = {key: value[key] for key in ("line", "col", "text")}
                output.update(pyright_type=None, confirms=False, note="probe has no type")
                output_alert["values"].append(output)
                try:
                    relative = source_path(repo, root, unit, alert, value)
                except ValueError as error:
                    output["note"] = f"no_probe: {error}"
                    continue
                groups.setdefault(root, {}).setdefault(relative, []).append((value, output))
    for root, files in groups.items():
        analyze_root(root, files, work_dir=work_dir, run=run, timeout_seconds=timeout_seconds)
    return results
