"""Proof that a located Python process call runs a command built from constants only; no I/O.

The proof is about one located call. Its command (the first argument, or `args=`) must be a
constant expression: a literal; `+`, `%`, an f-string, `str.format` or `str.join` over constants;
`shlex.split` of a constant; a conditional whose two values are constants; a list or tuple of
constants; `sys.executable` with `sys` the standard module; or a name bound exactly once, by one
plain assignment, to such a value, in a function around the call or at module level. No other
argument may change what runs. Anything these rules do not name is not proven.

It widens the literal proof of rule G2 and the argument-list proof of rule G8 (`argv_proof.py`):
a shell string may hold metacharacters, and a value may come through a name. Like those proofs
it rests on assumption A1 of the profile (the runtime, the executable search path and the
environment are trusted), and it is one source only: a filter needs a second, independent
confirmation of the same call.

Measured on stored candidates only (`artifacts/cwe78-const-proof/`); plan in
`docs/plans/pipeline-v2.md`.
"""

from __future__ import annotations

import ast
import hashlib
from collections.abc import Iterator, Mapping, Sequence
from typing import Any

from app.triage.keyword_values import REASON as _KEYWORD_VALUE_REASON
from app.triage.keyword_values import inert_value
from app.triage.types import SinkRecord, Span

ORIGIN_PROOF_VERSION = "const-origin-v1"
ASSUMPTION_A1 = "trusted runtime, executable search path and environment (A1)"

# Calls that take one shell string.
STRING_SINKS = frozenset(
    {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
)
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
# Calls whose every positional argument is part of what runs.
EXEC_SINKS = frozenset({"os.execv", "os.execvp", "os.execl", "os.execlp"})
ORIGIN_SINKS = STRING_SINKS | ARGV_SINKS | EXEC_SINKS
# Keywords that cannot change the program or its arguments; any other keyword keeps the call
# unproven (`env`, `executable`, `preexec_fn`, `user`, `**kwargs`, ...). Same list as rule G8.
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
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_MAX_DEPTH = 6

Scope = ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda | ast.Module
Key = tuple[str, str, tuple[int, int, int, int]]


class _NotConstant(Exception):
    """The expression is not a constant by these rules; the argument says why."""


def _dotted(node: ast.expr) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _own_nodes(scope: ast.AST) -> Iterator[ast.AST]:
    """The nodes of `scope` outside any nested function, lambda or class."""
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
            stack.extend(ast.iter_child_nodes(node))


def _parameters(scope: Scope) -> set[str]:
    if isinstance(scope, ast.Module):
        return set()
    args = scope.args
    names = {a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
    names |= {a.arg for a in (args.vararg, args.kwarg) if a is not None}
    return names


def _stored(target: ast.AST) -> set[str]:
    return {node.id for node in ast.walk(target) if isinstance(node, ast.Name)}


def _binding(node: ast.AST, name: str) -> str | None:  # noqa: PLR0911, PLR0912
    """How `node` binds `name`: "assign" (one plain assignment), "import", "other" or None."""
    if isinstance(node, ast.Assign):
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            return "assign" if node.targets[0].id == name else None
        stores = {
            n.id
            for target in node.targets
            for n in ast.walk(target)
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
        }
        return "other" if name in stores else None
    if isinstance(node, ast.AnnAssign):
        if isinstance(node.target, ast.Name) and node.target.id == name:
            return "assign" if node.value is not None else "other"
        return None
    if isinstance(node, ast.AugAssign):
        return "other" if name in _stored(node.target) else None
    if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
        return "other" if name in _stored(node.target) else None
    if isinstance(node, (ast.With, ast.AsyncWith)):
        targets = [item.optional_vars for item in node.items if item.optional_vars is not None]
        return "other" if any(name in _stored(target) for target in targets) else None
    if isinstance(node, ast.ExceptHandler):
        return "other" if node.name == name else None
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        bound = {alias.asname or alias.name.split(".")[0] for alias in node.names}
        return "import" if name in bound else None
    if isinstance(node, ast.NamedExpr):
        return "other" if node.target.id == name else None
    if isinstance(node, ast.Delete):
        return "other" if any(name in _stored(target) for target in node.targets) else None
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return "other" if node.name == name else None
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return "other" if name in node.names else None
    if isinstance(node, (ast.MatchAs, ast.MatchStar)):
        return "other" if node.name == name else None
    if isinstance(node, ast.MatchMapping):
        return "other" if node.rest == name else None
    return None


def _bindings(scope: ast.AST, name: str) -> list[tuple[str, ast.AST]]:
    """Every place in `scope`, outside its nested scopes, that binds `name`."""
    found: list[tuple[str, ast.AST]] = []
    for node in _own_nodes(scope):
        kind = _binding(node, name)
        if kind is not None:
            found.append((kind, node))
    return found


class _Prover:
    def __init__(self, tree: ast.Module, call: ast.Call) -> None:
        self.tree = tree
        parents = {
            child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)
        }
        self.scopes: list[Scope] = []
        self.in_class_body = False
        node: ast.AST = call
        nearest = True
        while node in parents:
            node = parents[node]
            if isinstance(node, ast.ClassDef):
                # A class body reads its own names first; only the nearest scope matters here.
                self.in_class_body = self.in_class_body or nearest
                nearest = False
            elif isinstance(node, _FUNCTIONS):
                self.scopes.append(node)
                nearest = False
        self.names: dict[str, int] = {}
        self.forms: set[str] = set()
        self.direct: set[ast.Name] = set()

    def shared(self, name: str) -> bool:
        """Whether any scope of the module declares `name` global or nonlocal."""
        return any(
            isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names
            for node in ast.walk(self.tree)
        )

    def module_import(self, module: str) -> bool:
        """`module` is bound only by a module-level import and by nothing around the call."""
        if any(module in _parameters(s) or _bindings(s, module) for s in self.scopes):
            return False
        found = _bindings(self.tree, module)
        return (
            bool(found) and all(kind == "import" for kind, _ in found) and not self.shared(module)
        )

    def check(self, node: ast.expr, depth: int = 0) -> None:  # noqa: PLR0912
        """Raise `_NotConstant` unless `node` is a constant expression."""
        if depth > _MAX_DEPTH:
            raise _NotConstant("too_deep")
        if isinstance(node, ast.Constant):
            if node.value is None or isinstance(node.value, (str, bytes, int, float, bool)):
                return
            raise _NotConstant("unsupported_expression")
        if isinstance(node, ast.JoinedStr):
            self.forms.add("f-string")
            for value in node.values:
                if isinstance(value, ast.FormattedValue):
                    self.check(value.value, depth + 1)
                    if value.format_spec is not None:
                        self.check(value.format_spec, depth + 1)
                else:
                    self.check(value, depth + 1)
            return
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            self.forms.add("+" if isinstance(node.op, ast.Add) else "%")
            self.check(node.left, depth + 1)
            self.check(node.right, depth + 1)
            return
        if isinstance(node, (ast.List, ast.Tuple)):
            for element in node.elts:
                if isinstance(element, ast.Starred):
                    raise _NotConstant("starred_element")
                self.check(element, depth + 1)
            return
        if isinstance(node, ast.IfExp):
            self.forms.add("conditional")
            self.check(node.body, depth + 1)
            self.check(node.orelse, depth + 1)
            return
        if isinstance(node, ast.Attribute):
            if _dotted(node) == "sys.executable" and self.module_import("sys"):
                self.forms.add("sys.executable")
                return
            raise _NotConstant("attribute")
        if isinstance(node, ast.Call):
            self.check_call(node, depth)
            return
        if isinstance(node, ast.Name):
            self.check_name(node, depth)
            return
        raise _NotConstant("unsupported_expression")

    def check_call(self, node: ast.Call, depth: int) -> None:
        if node.keywords or any(isinstance(arg, ast.Starred) for arg in node.args):
            raise _NotConstant("call")
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in {"format", "join"}:
            if not isinstance(func.value, (ast.Constant, ast.JoinedStr)):
                raise _NotConstant("call")
            self.forms.add("." + func.attr)
            for part in (func.value, *node.args):
                self.check(part, depth + 1)
            return
        if _dotted(func) == "shlex.split" and len(node.args) == 1 and self.module_import("shlex"):
            self.forms.add("shlex.split")
            self.check(node.args[0], depth + 1)
            return
        raise _NotConstant("call")

    def check_name(self, node: ast.Name, depth: int) -> None:
        name = node.id
        if self.shared(name):
            raise _NotConstant("name_declared_global_or_nonlocal")
        scopes: list[Scope] = [*self.scopes, self.tree]
        for scope in scopes:
            if name in _parameters(scope):
                raise _NotConstant("parameter")
            found = _bindings(scope, name)
            if not found:
                continue
            if len(found) != 1 or found[0][0] != "assign":
                raise _NotConstant("name_not_bound_exactly_once")
            statement = found[0][1]
            assert isinstance(statement, (ast.Assign, ast.AnnAssign))
            value = statement.value
            assert value is not None
            self.check(value, depth + 1)
            if isinstance(value, ast.List):
                # A list can change through any other read: append, item assignment, an alias,
                # a callee. It counts only when the command argument is its one read.
                reads = [
                    n
                    for n in ast.walk(scope)
                    if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load)
                ]
                if len(reads) != 1 or reads[0] is not node or node not in self.direct:
                    raise _NotConstant("list_read_elsewhere")
            self.names[name] = statement.lineno
            return
        raise _NotConstant("name_without_a_binding")

    def prove(self, commands: Sequence[ast.expr]) -> None:
        self.direct = {command for command in commands if isinstance(command, ast.Name)}
        if self.in_class_body and any(
            isinstance(node, ast.Name) for command in commands for node in ast.walk(command)
        ):
            raise _NotConstant("name_in_class_body")
        for command in commands:
            self.check(command)


def _commands(call: ast.Call, sink_kind: str) -> tuple[list[ast.expr] | None, str, bool | None]:
    """The expressions that decide what runs, or (None, why not); and the literal `shell=`."""
    keywords: dict[str, ast.expr] = {}
    for keyword in call.keywords:
        if keyword.arg is None:
            return None, "keyword_can_change_the_command", None
        keywords[keyword.arg] = keyword.value
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        return None, "command_argument_not_unique", None
    if sink_kind in EXEC_SINKS:
        if keywords or not call.args:
            return None, "command_argument_not_unique", None
        return list(call.args), "", None
    shell: bool | None = None
    for name, value in keywords.items():
        if name == "shell":
            if not (isinstance(value, ast.Constant) and isinstance(value.value, bool)):
                return None, "shell_not_a_literal", None
            shell = value.value
        elif name not in _INERT_KEYWORDS and name not in {"args", "command", "cmd"}:
            return None, "keyword_can_change_the_command", None
        elif name in _INERT_KEYWORDS and not inert_value(value):
            return None, _KEYWORD_VALUE_REASON, None
    named = [keywords[name] for name in ("args", "command", "cmd") if name in keywords]
    if len(call.args) > 1:
        return None, "extra_positional_argument", None
    if len(call.args) + len(named) != 1:
        return None, "command_argument_not_unique", None
    return [call.args[0] if call.args else named[0]], "", shell


def _call_at(tree: ast.Module, span: Span) -> ast.Call | None:
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and node.lineno == span["startLine"]
            and node.col_offset == span["startColumn"] - 1
            and node.end_lineno == span["endLine"]
            and node.end_col_offset == span["endColumn"] - 1
        ):
            return node
    return None


def constant_origin_proof(
    sink: SinkRecord | None, source: str | None, tree: ast.Module | None = None
) -> tuple[dict[str, Any] | None, str]:
    """(proof, "") when the located call runs a command built from constants, else (None, why)."""
    if sink is None or source is None:
        return None, "call_not_located"
    if sink["sink_kind"] not in ORIGIN_SINKS:
        return None, "call_not_covered"
    if tree is None:
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError):
            return None, "source_unparsable"
    call = _call_at(tree, sink["span"])
    if call is None:
        return None, "call_not_located"
    commands, why, shell = _commands(call, sink["sink_kind"])
    if commands is None:
        return None, why
    prover = _Prover(tree, call)
    try:
        prover.prove(commands)
    except _NotConstant as reason:
        return None, str(reason)
    span = sink["span"]
    lines = source.splitlines(keepends=True)
    segment = "".join(lines[span["startLine"] - 1 : span["endLine"]])
    return {
        "id": ORIGIN_PROOF_VERSION,
        "sink_kind": sink["sink_kind"],
        "sink_span": dict(span),
        "source_sha256": hashlib.sha256(segment.encode()).hexdigest(),
        "forms": sorted(prover.forms),
        "names": dict(sorted(prover.names.items())),
        "literal_at_the_call": not prover.names and not prover.forms,
        "shell": shell,
        "assumptions": ASSUMPTION_A1,
    }, ""


def constant_origin_proofs(
    sinks: Sequence[SinkRecord], sources: Mapping[str, str]
) -> dict[Key, dict[str, Any]]:
    """Every located call's proof or reason, keyed by (path, sink kind, call corners)."""
    trees: dict[str, ast.Module | None] = {}
    found: dict[Key, dict[str, Any]] = {}
    for sink in sinks:
        path = sink["path"]
        source = sources.get(path)
        if source is not None and path not in trees:
            try:
                trees[path] = ast.parse(source)
            except (SyntaxError, ValueError, RecursionError):
                trees[path] = None
        span = sink["span"]
        key = (
            path,
            sink["sink_kind"],
            (span["startLine"], span["startColumn"], span["endLine"], span["endColumn"]),
        )
        if source is not None and trees.get(path) is None:
            found[key] = {"id": None, "not_proven": "source_unparsable"}
            continue
        proof, why = constant_origin_proof(sink, source, trees.get(path))
        found[key] = proof if proof is not None else {"id": None, "not_proven": why}
    return found
