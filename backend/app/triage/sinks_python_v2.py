"""Opt-in extension of the Python locator for pexpect and anyio process calls."""

from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence

from app.triage.sinks_python import (
    _PYTHON_LINES,
    _argument,
    _callee,
    _imports,
    _segment,
    _span,
    locate_python_sinks,
)
from app.triage.types import SinkRecord

PYTHON_LOCATOR_V2 = "python-sinks-v2"
_B1_CALLEES = frozenset(
    {
        "pexpect.spawn",
        "pexpect.run",
        "pexpect.popen_spawn.PopenSpawn",
        "anyio.run_process",
        "anyio.open_process",
    }
)
_B1_MODULES = frozenset({"pexpect", "pexpect.popen_spawn", "anyio"})


def _scope_imports(scope: ast.AST) -> tuple[dict[str, str], dict[str, str], set[str]]:
    """Extend v1's import maps, conservatively rejecting names rebound in this scope.

    Nested scopes have their own bindings. A local definition, parameter or assignment
    hides an imported name throughout its scope; this is location, not dynamic dispatch.
    """
    imports: list[ast.stmt] = []
    shadowed: set[str] = set()
    pending = list(ast.iter_child_nodes(scope))
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            shadowed.add(node.name)
            continue
        if isinstance(node, ast.Lambda):
            continue
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            imports.append(node)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            shadowed.add(node.id)
        elif isinstance(node, ast.arg):
            shadowed.add(node.arg)
        elif isinstance(node, ast.ExceptHandler) and node.name is not None:
            shadowed.add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            # Resolving a rebinding in another scope would require execution/data flow.
            shadowed.update(node.names)
        pending.extend(ast.iter_child_nodes(node))

    modules, direct = _imports(ast.Module(body=imports, type_ignores=[]))
    for node in imports:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in _B1_MODULES:
                    local = alias.asname or alias.name.split(".")[0]
                    modules[local] = alias.name if alias.asname else local
                elif alias.asname is None and alias.name.split(".")[0] in _B1_MODULES:
                    # `import a.b` binds the head `a` to module `a`, so a sibling submodule
                    # import must not hide a real `import a` of a B1 module root.
                    head = alias.name.split(".")[0]
                    modules[head] = head
                else:
                    shadowed.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                if node.level == 0 and node.module in _B1_MODULES:
                    direct[local] = f"{node.module}.{alias.name}"
                else:
                    shadowed.add(local)
    return modules, direct, shadowed


def _nested_callee(
    function: ast.expr, modules: Mapping[str, str], direct: Mapping[str, str]
) -> str | None:
    canonical = _callee(ast.Call(func=function, args=[], keywords=[]), modules, direct)
    if canonical is None and isinstance(function, ast.Attribute):
        parent = _nested_callee(function.value, modules, direct)
        if parent is not None:
            return f"{parent}.{function.attr}"
    return canonical


class _B1Locator(ast.NodeVisitor):
    def __init__(self, path: str, lines: Sequence[bytes]) -> None:
        self.path = path
        self.lines = lines
        self.sinks: list[SinkRecord] = []
        self.modules: dict[str, str] = {}
        self.direct: dict[str, str] = {}

    def _visit_scope(self, node: ast.AST) -> None:
        modules, direct, shadowed = _scope_imports(node)
        previous_modules, previous_direct = self.modules, self.direct
        hidden = shadowed | modules.keys() | direct.keys()
        self.modules = {key: value for key, value in self.modules.items() if key not in hidden}
        self.direct = {key: value for key, value in self.direct.items() if key not in hidden}
        self.modules.update({key: value for key, value in modules.items() if key not in shadowed})
        self.direct.update({key: value for key, value in direct.items() if key not in shadowed})
        self.generic_visit(node)
        self.modules, self.direct = previous_modules, previous_direct

    visit_Module = _visit_scope
    visit_FunctionDef = _visit_scope
    visit_AsyncFunctionDef = _visit_scope
    visit_ClassDef = _visit_scope
    visit_Lambda = _visit_scope

    def visit_Call(self, node: ast.Call) -> None:
        canonical = _nested_callee(node.func, self.modules, self.direct)
        if canonical in _B1_CALLEES:
            assert canonical is not None
            args = [
                _argument(self.lines, value, position=index, keyword=None)
                for index, value in enumerate(node.args)
            ]
            args.extend(
                _argument(self.lines, keyword.value, position=None, keyword=keyword.arg)
                for keyword in node.keywords
            )
            self.sinks.append(
                {
                    "path": self.path,
                    "span": _span(node),
                    "callee": _segment(self.lines, node.func),
                    "sink_kind": canonical,
                    "args": args,
                }
            )
        self.generic_visit(node)


def locate_python_sinks_v2(path: str, source: str) -> list[SinkRecord]:
    """Return v1's records unchanged plus imported B1 calls, in source order.

    Parsing and argument metadata use v1's contract and exceptions. Added callees use
    lexical import resolution and conservative shadowing, without judging vulnerability.
    """
    sinks = locate_python_sinks(path, source)
    tree = ast.parse(source, filename=path)
    locator = _B1Locator(
        path, [match[0].encode("utf-8") for match in _PYTHON_LINES.finditer(source)]
    )
    locator.visit(tree)
    return sorted(
        [*sinks, *locator.sinks],
        key=lambda item: (
            item["span"]["startLine"],
            item["span"]["startColumn"],
            item["span"]["endLine"],
            item["span"]["endColumn"],
            item["sink_kind"],
        ),
    )
