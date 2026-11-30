"""Opt-in v2-compatible Python sink location with iterative AST traversal."""

from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence

from app.triage.sinks_python import (
    _PYTHON_LINES,
    _argument,
    _callee,
    _segment,
    _span,
    locate_python_sinks,
)
from app.triage.sinks_python_v2 import _B1_CALLEES, _scope_imports
from app.triage.types import SinkRecord

PYTHON_LOCATOR_V3 = "python-sinks-v3"
_SCOPES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def _nested_callee(
    function: ast.expr, modules: Mapping[str, str], direct: Mapping[str, str]
) -> str | None:
    """Resolve v2's attribute chains without consuming the Python call stack."""
    attributes: list[str] = []
    while True:
        canonical = _callee(ast.Call(func=function, args=[], keywords=[]), modules, direct)
        if canonical is not None:
            return ".".join([canonical, *reversed(attributes)])
        if not isinstance(function, ast.Attribute):
            return None
        attributes.append(function.attr)
        function = function.value


def _b1_sinks(path: str, lines: Sequence[bytes], tree: ast.AST) -> list[SinkRecord]:
    sinks: list[SinkRecord] = []
    pending: list[tuple[ast.AST, dict[str, str], dict[str, str]]] = [(tree, {}, {})]
    while pending:
        node, modules, direct = pending.pop()
        if isinstance(node, _SCOPES):
            local_modules, local_direct, shadowed = _scope_imports(node)
            hidden = shadowed | local_modules.keys() | local_direct.keys()
            modules = {key: value for key, value in modules.items() if key not in hidden}
            direct = {key: value for key, value in direct.items() if key not in hidden}
            modules.update(
                {key: value for key, value in local_modules.items() if key not in shadowed}
            )
            direct.update(
                {key: value for key, value in local_direct.items() if key not in shadowed}
            )
        if isinstance(node, ast.Call):
            canonical = _nested_callee(node.func, modules, direct)
            if canonical in _B1_CALLEES:
                assert canonical is not None
                args = [
                    _argument(lines, value, position=index, keyword=None)
                    for index, value in enumerate(node.args)
                ]
                args.extend(
                    _argument(lines, keyword.value, position=None, keyword=keyword.arg)
                    for keyword in node.keywords
                )
                sinks.append(
                    {
                        "path": path,
                        "span": _span(node),
                        "callee": _segment(lines, node.func),
                        "sink_kind": canonical,
                        "args": args,
                    }
                )
        # Each frame owns its lexical maps; a nested scope cannot change its siblings.
        pending.extend(
            (child, modules, direct) for child in reversed(list(ast.iter_child_nodes(node)))
        )
    return sinks


def locate_python_sinks_v3(path: str, source: str) -> list[SinkRecord]:
    """Return v2's records without recursive traversal; keep parser errors unchanged."""
    # V1 already uses iterative ast.walk for imports and calls, with nonrecursive helpers.
    sinks = locate_python_sinks(path, source)
    tree = ast.parse(source, filename=path)
    lines = [match[0].encode("utf-8") for match in _PYTHON_LINES.finditer(source)]
    return sorted(
        [*sinks, *_b1_sinks(path, lines, tree)],
        key=lambda item: (
            item["span"]["startLine"],
            item["span"]["startColumn"],
            item["span"]["endLine"],
            item["span"]["endColumn"],
            item["sink_kind"],
        ),
    )
