"""Where a Bandit B608 alert's SQL text goes, for the same-point merge of `sql-call-site-v3`.

The merge `sql-call-site-v2` joins a B608 alert to a located DB-API execution call only through a
statement `name = <string>` that `sql_sites.locate_all_strings` accepts. Two other cases mean the
same point of execution and are what `sql-call-site-v3` adds (artifacts/cwe89-deep-eval, plan
section 38):

- **same expression**: the B608 alert's start point lies inside the reported region of a CodeQL or
  Semgrep alert outside any located call (a call the locator does not know, such as
  `pd.read_sql_query` or `conn.fetchrow`);
- **consumer call**: the SQL expression the B608 alert is part of is an argument of a call, or is
  assigned to one local name whose single definition reaches exactly one call that takes the name as
  an argument, in the same block or a block nested in it, with no other binding and no other use of
  the name between them.

`string_consumer` finds that call, or says why there is none. It reads the module's AST only;
nothing runs.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from typing import Any, TypedDict

SAME_POINT_LOCATOR = "sql-same-point-v1"
SAME_EXPRESSION = "same_expression"
CONSUMER_CALL = "consumer_call"

# Why a B608 alert does not join another unit.
UNPARSED = "module_not_parsed"
STRING_NOT_FOUND = "string_not_found"
NOT_ONE_NAME = "not_an_argument_or_one_name_assignment"
NOT_LOCAL = "name_declared_global_or_nonlocal"
APPENDED = "name_appended_before_use"
REBOUND = "name_rebound_before_use"
OTHER_USE = "name_used_elsewhere_before_its_call"
NO_CALL = "no_call_takes_the_name"
SEVERAL_CALLS = "several_calls_take_the_name"
OTHER_BLOCK = "call_in_another_block"
NO_PARTNER = "no_codeql_or_semgrep_alert_at_the_same_point"
SEVERAL_PARTNERS = "several_units_at_the_same_point"

# Calls that build a string rather than consume it.
STRING_METHODS = frozenset(
    {
        "format",
        "format_map",
        "join",
        "replace",
        "strip",
        "lstrip",
        "rstrip",
        "upper",
        "lower",
        "encode",
        "decode",
        "removeprefix",
        "removesuffix",
    }
)
_BLOCKS = ("body", "orelse", "finalbody", "handlers")


class Consumer(TypedDict):
    kind: str  # "argument" or "assigned"
    callee: str
    span: dict[str, int]  # SARIF-style region of the call: 1-based columns, end column exclusive
    variable: str | None
    definition: dict[str, int] | None


def region_of(node: ast.AST) -> dict[str, int]:
    return {
        "startLine": node.lineno,  # type: ignore[attr-defined]
        "startColumn": node.col_offset + 1,  # type: ignore[attr-defined]
        "endLine": node.end_lineno or node.lineno,  # type: ignore[attr-defined]
        "endColumn": (node.end_col_offset or 0) + 1,  # type: ignore[attr-defined]
    }


def contains_point(region: Mapping[str, Any], line: int, column: int | None) -> bool:
    """Whether (line, column) is in a SARIF region (end column exclusive; no column: whole line)."""
    start_line = region.get("startLine")
    if start_line is None:
        return False
    end_line = region.get("endLine") or start_line
    start = (start_line, region.get("startColumn") or 1)
    end_column = region.get("endColumn")
    end = (end_line, end_column) if end_column is not None else (end_line + 1, 0)
    return start <= (line, column or 1) < end


class Module:
    """One parsed module, with the parent of every node."""

    def __init__(self, text: str) -> None:
        self.tree = ast.parse(text)
        self.parents: dict[ast.AST, ast.AST] = {
            child: node for node in ast.walk(self.tree) for child in ast.iter_child_nodes(node)
        }

    def string_at(self, line: int, column: int) -> ast.expr | None:
        """The string constant or f-string Bandit reported at (line, column), 1-based column."""
        strings: list[ast.expr] = [
            node
            for node in ast.walk(self.tree)
            if isinstance(node, (ast.Constant, ast.JoinedStr)) and _is_string(node)
        ]
        exact = [n for n in strings if n.lineno == line and n.col_offset == column - 1]
        if exact:
            return next((n for n in exact if isinstance(n, ast.JoinedStr)), exact[0])
        spanning = [n for n in strings if n.lineno <= line <= (n.end_lineno or n.lineno)]
        if not spanning:
            return None
        return min(spanning, key=lambda n: (n.end_lineno or n.lineno) - n.lineno)

    def sql_expression(self, node: ast.expr) -> ast.expr:
        """The whole expression that builds SQL text from `node`: %, +, f-strings, str methods."""
        expr: ast.AST = node
        while expr in self.parents:
            parent = self.parents[expr]
            if isinstance(parent, (ast.BinOp, ast.JoinedStr, ast.FormattedValue, ast.IfExp)):
                expr = parent
            elif (
                isinstance(parent, ast.Attribute)
                and parent.value is expr
                and parent.attr in STRING_METHODS
            ):
                call = self.parents.get(parent)
                if not isinstance(call, ast.Call):
                    break
                expr = call
            elif (
                isinstance(parent, ast.Call) and _is_string_call(parent) and expr is not parent.func
            ):
                expr = parent
            else:
                break
        assert isinstance(expr, ast.expr)
        return expr


def _is_string(node: ast.AST) -> bool:
    return isinstance(node, ast.JoinedStr) or (
        isinstance(node, ast.Constant) and isinstance(node.value, str)
    )


def _is_string_call(call: ast.Call) -> bool:
    return isinstance(call.func, ast.Attribute) and call.func.attr in STRING_METHODS


def _scope(module: Module, node: ast.AST) -> ast.AST:
    while node in module.parents:
        node = module.parents[node]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            return node
    return module.tree


def _statement(module: Module, node: ast.AST) -> ast.stmt:
    while not isinstance(node, ast.stmt):
        node = module.parents[node]
    return node


def _block_holding(module: Module, stmt: ast.stmt) -> tuple[ast.AST, list[ast.stmt]] | None:
    parent = module.parents.get(stmt)
    if parent is None:
        return None
    for field in _BLOCKS:
        block = getattr(parent, field, None)
        if isinstance(block, list) and stmt in block:
            return parent, block
    return None


def _position(node: ast.AST) -> tuple[int, int]:
    return node.lineno, node.col_offset  # type: ignore[attr-defined]


def _bindings(scope: ast.AST, name: str) -> tuple[list[ast.AST], bool]:
    """Every node binding `name` in `scope` (not nested scopes); whether it is global/nonlocal."""
    found: list[ast.AST] = []
    declared = False

    def visit(node: ast.AST) -> None:
        nonlocal declared
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                continue
            if isinstance(child, (ast.Global, ast.Nonlocal)) and name in child.names:
                declared = True
            if (
                isinstance(child, ast.Name)
                and child.id == name
                and isinstance(child.ctx, (ast.Store, ast.Del))
            ):
                found.append(child)
            if isinstance(child, ast.AugAssign) and isinstance(child.target, ast.Name):
                if child.target.id == name:
                    found.append(child)
            visit(child)

    visit(scope)
    return found, declared


def _loads(scope: ast.AST, name: str) -> list[ast.Name]:
    out: list[ast.Name] = []

    def visit(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                continue
            if isinstance(child, ast.Name) and child.id == name and isinstance(child.ctx, ast.Load):
                out.append(child)
            visit(child)

    visit(scope)
    return out


def string_consumer(module: Module, line: int, column: int) -> tuple[Consumer | None, str | None]:
    """The call that consumes the SQL text of the B608 alert at (line, column), or why none does."""
    string = module.string_at(line, column)
    if string is None:
        return None, STRING_NOT_FOUND
    expr = module.sql_expression(string)
    parent = module.parents.get(expr)
    if isinstance(parent, ast.keyword):
        parent = module.parents.get(parent)
    if isinstance(parent, ast.Call) and expr is not parent.func and not _is_string_call(parent):
        return {
            "kind": "argument",
            "callee": ast.unparse(parent.func)[:120],
            "span": region_of(parent),
            "variable": None,
            "definition": None,
        }, None
    if not (
        isinstance(parent, ast.Assign)
        and parent.value is expr
        and len(parent.targets) == 1
        and isinstance(parent.targets[0], ast.Name)
    ):
        return None, NOT_ONE_NAME
    name = parent.targets[0].id
    scope = _scope(module, parent)
    bindings, declared = _bindings(scope, name)
    if declared:
        return None, NOT_LOCAL
    after = _position(parent.targets[0])
    following = sorted(
        (b for b in bindings if _position(b) > after and _statement(module, b) is not parent),
        key=_position,
    )
    limit = _position(following[0]) if following else (10**9, 0)
    uses = [n for n in _loads(scope, name) if after < _position(n) < limit]
    calls: list[ast.Call] = []
    for use in uses:
        holder = module.parents.get(use)
        if isinstance(holder, ast.keyword):
            holder = module.parents.get(holder)
        if isinstance(holder, ast.Call) and use is not holder.func and not _is_string_call(holder):
            calls.append(holder)
        else:
            return None, OTHER_USE
    if not calls:
        if following and isinstance(following[0], ast.AugAssign):
            return None, APPENDED
        return None, REBOUND if following else NO_CALL
    if len({id(c) for c in calls}) > 1:
        return None, SEVERAL_CALLS
    call = calls[0]
    if (
        following
        and isinstance(following[0], ast.AugAssign)
        and _position(following[0]) < _position(call)
    ):
        return None, APPENDED
    held = _block_holding(module, parent)
    consumer_stmt = _statement(module, call)
    if held is None:
        return None, OTHER_BLOCK
    _, block = held
    index = block.index(parent)
    if not any(
        stmt is consumer_stmt or _encloses(module, stmt, consumer_stmt)
        for stmt in block[index + 1 :]
    ):
        return None, OTHER_BLOCK
    return {
        "kind": "assigned",
        "callee": ast.unparse(call.func)[:120],
        "span": region_of(call),
        "variable": name,
        "definition": {"startLine": parent.lineno, "endLine": parent.end_lineno or parent.lineno},
    }, None


def _encloses(module: Module, outer: ast.stmt, inner: ast.stmt) -> bool:
    node: ast.AST = inner
    while node in module.parents:
        node = module.parents[node]
        if node is outer:
            return True
    return False


def parse_modules(sources: Mapping[str, str], paths: set[str]) -> dict[str, Module | None]:
    """The parsed modules of `paths`; None for a module that does not parse."""
    modules: dict[str, Module | None] = {}
    for path in sorted(paths):
        text = sources.get(path)
        try:
            modules[path] = Module(text) if text is not None else None
        except (SyntaxError, ValueError):
            modules[path] = None
    return modules
