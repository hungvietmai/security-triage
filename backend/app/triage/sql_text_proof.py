"""Proof that the SQL text a Bandit B608 alert reports holds no value that is data; no I/O.

The proof is about one reported expression: the whole text-building expression around the string
Bandit names (climbing through `+`, `%`, `*`, f-strings, `str.format`, `str.join` and the two
values of a conditional). Anything these rules do not name is not proven.

- `values_not_data`: every value put into the text is a literal, a name bound exactly once (one
  plain assignment in a function around the expression or at module level, never a parameter) to
  such a value, a number (`%d`-style conversions, `int()`, `float()`, `len()`), or placeholder
  text (a literal repeated, `"sep".join` over literals);
- `literals_only`: the expression is built from literals only;
- `not_executed`: the expression is passed straight to `print`, to a `logging` call (the standard
  module, or a name bound once at module level by `logging.getLogger`), to `warnings.warn`, to
  the call a `raise` statement raises, or is compared.

For the first two the text must also go to a known place: straight into a call that is not a
container method, or into one local name whose every binding in the function is such a proven
text and whose every read is an argument of such a call. A text that is returned, stored in a
container or an attribute, or changed by a method is not proven. The proof does not look inside
the call that takes the text.

It follows the binding rule of `const_origin.py` (rule G9): a name counts only when its one
binding is seen. It is one source only: rule G10 (`sql_text_evidence.py`) filters nothing unless
CodeQL's evidence query confirms the same expression, and it acts on `values_not_data` alone,
the one reason that passed its gate (`artifacts/cwe89-values/`, plan
`docs/plans/pipeline-v2.md` section 18). Version 2 differs from the gated `sql-value-proof-v1`
in one way, and only by proving less: a text handed to a container method (`queries.append(...)`)
is not proven.
"""

from __future__ import annotations

import ast
import hashlib
import re
from collections.abc import Iterator
from typing import Any

PROOF_VERSION = "sql-value-proof-v2"
VALUES_NOT_DATA = "values_not_data"
LITERALS_ONLY = "literals_only"
NOT_EXECUTED = "not_executed"

NUMERIC_CALLS = frozenset({"int", "float", "len"})
# `%c` is left out: it accepts a one-character string, which can be a quote.
NUMERIC_CONVERSIONS = frozenset("diouxXeEfFgG")
LOG_METHODS = frozenset(
    {"debug", "info", "warning", "warn", "error", "exception", "critical", "fatal", "log"}
)
# Methods that put their argument into a container; the text may later be joined with data.
CONTAINER_METHODS = frozenset(
    {
        "append",
        "extend",
        "insert",
        "add",
        "appendleft",
        "extendleft",
        "update",
        "setdefault",
        "put",
        "put_nowait",
    }
)
CONTAINER_BUILTINS = frozenset({"list", "dict", "set", "tuple"})
_CONVERSION = re.compile(
    r"%(?:\((?P<key>[^)]*)\))?(?P<flags>[#0\- +]*)(?P<width>\*|\d+)?"
    r"(?:\.(?P<precision>\*|\d+))?[hlL]?(?P<conv>.)",
    re.DOTALL,
)
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_COLLECTIONS = (
    ast.Tuple,
    ast.List,
    ast.Set,
    ast.Dict,
    ast.ListComp,
    ast.GeneratorExp,
    ast.SetComp,
)
_MAX_DEPTH = 8


class _NotProven(Exception):
    """Not proven by these rules; the argument says why."""


def _own_nodes(scope: ast.AST) -> Iterator[ast.AST]:
    """The nodes of `scope` outside any nested function, lambda or class."""
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
            stack.extend(ast.iter_child_nodes(node))


def _parameters(scope: ast.AST) -> set[str]:
    if not isinstance(scope, _FUNCTIONS):
        return set()
    args = scope.args
    names = {a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
    names |= {a.arg for a in (args.vararg, args.kwarg) if a is not None}
    return names


def _stored(target: ast.AST) -> set[str]:
    return {node.id for node in ast.walk(target) if isinstance(node, ast.Name)}


def _binds(node: ast.AST, name: str) -> bool:  # noqa: PLR0911
    """Whether `node` binds `name`, in any way."""
    if isinstance(node, ast.Assign):
        return any(name in _stored(target) for target in node.targets)
    if isinstance(node, (ast.AnnAssign, ast.AugAssign)):
        return name in _stored(node.target)
    if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
        return name in _stored(node.target)
    if isinstance(node, (ast.With, ast.AsyncWith)):
        return any(
            item.optional_vars is not None and name in _stored(item.optional_vars)
            for item in node.items
        )
    if isinstance(node, ast.ExceptHandler):
        return node.name == name
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return name in {alias.asname or alias.name.split(".")[0] for alias in node.names}
    if isinstance(node, ast.NamedExpr):
        return node.target.id == name
    if isinstance(node, ast.Delete):
        return any(name in _stored(target) for target in node.targets)
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name == name
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return name in node.names
    if isinstance(node, (ast.MatchAs, ast.MatchStar)):
        return node.name == name
    if isinstance(node, ast.MatchMapping):
        return node.rest == name
    return False


def _bindings(scope: ast.AST, name: str) -> list[ast.AST]:
    return [node for node in _own_nodes(scope) if _binds(node, name)]


def _plain_assignment(node: ast.AST, name: str) -> ast.expr | None:
    """The value of `name = value` (one plain target, or an annotated assignment with a value)."""
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        target = node.targets[0]
        if isinstance(target, ast.Name) and target.id == name:
            return node.value
    if (
        isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == name
    ):
        return node.value
    return None


def _literal(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and (
        node.value is None or isinstance(node.value, (str, bytes, int, float, bool))
    )


def _literal_text(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes))


def _is_string(node: ast.AST) -> bool:
    return isinstance(node, ast.JoinedStr) or _literal_text(node)


def _method_call(
    node: ast.AST | None, names: frozenset[str] = frozenset({"format", "join"})
) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in names
    )


class _Prover:
    def __init__(self, tree: ast.Module) -> None:
        self.tree = tree
        self.parents: dict[ast.AST, ast.AST] = {
            child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)
        }
        self.scopes: list[ast.AST] = []
        self.in_class_body = False
        self.used: set[str] = set()
        self.names: dict[str, int] = {}

    # --- where the expression is ---------------------------------------------------------

    def enter(self, node: ast.AST) -> None:
        """Record the function scopes around `node`, innermost first."""
        self.scopes, self.in_class_body, nearest = [], False, True
        while node in self.parents:
            node = self.parents[node]
            if isinstance(node, ast.ClassDef):
                self.in_class_body = self.in_class_body or nearest
                nearest = False
            elif isinstance(node, _FUNCTIONS):
                self.scopes.append(node)
                nearest = False

    def shared(self, name: str) -> bool:
        return any(
            isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names
            for node in ast.walk(self.tree)
        )

    def unbound(self, name: str) -> bool:
        """`name` is bound nowhere around the expression: it is the builtin."""
        return not self.shared(name) and not any(
            name in _parameters(scope) or _bindings(scope, name)
            for scope in (*self.scopes, self.tree)
        )

    def module_import(self, module: str) -> bool:
        """`module` is bound only by a module-level `import module`, by nothing around it."""
        if self.shared(module) or any(
            module in _parameters(s) or _bindings(s, module) for s in self.scopes
        ):
            return False
        found = _bindings(self.tree, module)
        return bool(found) and all(
            isinstance(node, ast.Import)
            and any(a.name == module and a.asname in (None, module) for a in node.names)
            for node in found
        )

    def building_parent(self, node: ast.AST) -> ast.AST | None:  # noqa: PLR0911
        """The parent of `node` when it builds a longer text from it, else None."""
        parent = self.parents.get(node)
        if isinstance(parent, ast.BinOp) and isinstance(parent.op, (ast.Add, ast.Mod, ast.Mult)):
            return parent
        if isinstance(parent, (ast.JoinedStr, ast.FormattedValue)):
            return parent
        if isinstance(parent, ast.IfExp) and node is not parent.test:
            return parent
        if isinstance(parent, ast.Attribute) and parent.attr in {"format", "join"}:
            call = self.parents.get(parent)
            return call if isinstance(call, ast.Call) and call.func is parent else None
        if isinstance(parent, ast.keyword):
            call = self.parents.get(parent)
            return call if _method_call(call, frozenset({"format"})) else None
        if isinstance(parent, ast.Call):
            return parent if node is not parent.func and _method_call(parent) else None
        if isinstance(parent, _COLLECTIONS):
            outer = self.parents.get(parent)
            if isinstance(outer, ast.BinOp) and isinstance(outer.op, ast.Mod):
                return parent if outer.right is parent else None
            if isinstance(outer, ast.BinOp) and isinstance(outer.op, ast.Mult):
                return parent
            if isinstance(outer, ast.Call) and _method_call(outer) and parent in outer.args:
                return parent
        return None

    def expression_of(self, string: ast.AST) -> ast.AST:
        node = string
        while True:
            parent = self.building_parent(node)
            if parent is None:
                return node
            node = parent

    # --- what the text is built from -----------------------------------------------------

    def value(self, node: ast.AST, depth: int = 0) -> None:  # noqa: PLR0911, PLR0912
        """Raise `_NotProven` unless `node` is text or a value that is not data."""
        if depth > _MAX_DEPTH:
            raise _NotProven("too_deep")
        if isinstance(node, ast.Constant):
            if not _literal(node):
                raise _NotProven("unsupported_constant")
            self.used.add("literal")
            return
        if isinstance(node, ast.JoinedStr):
            for part in node.values:
                if isinstance(part, ast.FormattedValue):
                    spec = part.format_spec
                    if spec is not None and not (
                        isinstance(spec, ast.JoinedStr) and all(_literal(v) for v in spec.values)
                    ):
                        raise _NotProven("format_spec_not_literal")
                    self.value(part.value, depth + 1)
                else:
                    self.value(part, depth + 1)
            return
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            self.value(node.left, depth + 1)
            self.value(node.right, depth + 1)
            return
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            self.percent(node, depth)
            return
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            self.repeated(node)
            return
        if isinstance(node, ast.IfExp):
            self.value(node.body, depth + 1)
            self.value(node.orelse, depth + 1)
            return
        if isinstance(node, ast.Call):
            self.call(node, depth)
            return
        if isinstance(node, ast.Name):
            self.name(node, depth, collection=False)
            return
        raise _NotProven("value_" + type(node).__name__.lower())

    def repeated(self, node: ast.BinOp) -> None:
        """`"?" * n`, `["%s"] * n`: literal text repeated; the count cannot add text."""
        for side in (node.left, node.right):
            if _literal_text(side):
                self.used.add("placeholder")
                return
            if (
                isinstance(side, (ast.List, ast.Tuple))
                and side.elts
                and all(_literal(e) for e in side.elts)
            ):
                self.used.add("placeholder")
                return
        raise _NotProven("repeat_of_a_non_literal")

    def percent(self, node: ast.BinOp, depth: int) -> None:
        right = node.right
        left = node.left
        template = (
            left.value if isinstance(left, ast.Constant) and isinstance(left.value, str) else None
        )
        self.value(left, depth + 1)
        if isinstance(right, ast.Dict):
            if any(key is None or not _literal(key) for key in right.keys):
                raise _NotProven("percent_mapping_keys")
            for item in right.values:
                self.value(item, depth + 1)
            return
        items = list(right.elts) if isinstance(right, ast.Tuple) else [right]
        if any(isinstance(item, ast.Starred) for item in items):
            raise _NotProven("starred_value")
        conversions: list[str] | None = None
        if template is not None:
            found = [m for m in _CONVERSION.finditer(template) if m.group("conv") != "%"]
            plain = all(
                m.group("key") is None
                and "*" not in (m.group("width") or "") + (m.group("precision") or "")
                for m in found
            )
            if plain and len(found) == len(items):
                conversions = [m.group("conv") for m in found]
        for index, item in enumerate(items):
            if conversions is not None and conversions[index] in NUMERIC_CONVERSIONS:
                self.used.add("numeric")
                continue
            self.value(item, depth + 1)

    def numeric_call(self, node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in NUMERIC_CALLS
            and self.unbound(node.func.id)
        )

    def call(self, node: ast.Call, depth: int) -> None:
        func = node.func
        if any(isinstance(arg, ast.Starred) for arg in node.args) or any(
            k.arg is None for k in node.keywords
        ):
            raise _NotProven("call_with_unpacked_arguments")
        if self.numeric_call(node):
            self.used.add("numeric")
            return
        if isinstance(func, ast.Name) and func.id in {"str", "repr"} and self.unbound(func.id):
            if len(node.args) == 1 and not node.keywords and self.numeric_call(node.args[0]):
                self.used.add("numeric")
                return
            raise _NotProven("call_str_of_a_non_number")
        if isinstance(func, ast.Attribute) and func.attr == "format":
            self.value(func.value, depth + 1)
            for arg in (*node.args, *(k.value for k in node.keywords)):
                self.value(arg, depth + 1)
            return
        if isinstance(func, ast.Attribute) and func.attr == "join":
            if not _literal_text(func.value):
                raise _NotProven("join_on_a_non_literal")
            if len(node.args) != 1 or node.keywords:
                raise _NotProven("join_arguments")
            self.used.add("literal")
            self.joined(node.args[0], depth + 1)
            return
        raise _NotProven("call")

    def joined(self, node: ast.AST, depth: int) -> None:
        """The one argument of `"sep".join(...)`: a collection of proven values."""
        if depth > _MAX_DEPTH:
            raise _NotProven("too_deep")
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for element in node.elts:
                if isinstance(element, ast.Starred):
                    raise _NotProven("starred_value")
                self.value(element, depth + 1)
            return
        if isinstance(node, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            if not _literal(node.elt):
                raise _NotProven("join_over_computed_elements")
            self.used.add("placeholder")
            return
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            self.repeated(node)
            return
        if _literal_text(node):
            self.used.add("literal")
            return
        if isinstance(node, ast.Name):
            self.name(node, depth, collection=True)
            return
        raise _NotProven("join_over_" + type(node).__name__.lower())

    def name(self, node: ast.Name, depth: int, *, collection: bool) -> None:
        name = node.id
        if self.in_class_body:
            raise _NotProven("name_in_class_body")
        if self.shared(name):
            raise _NotProven("name_declared_global_or_nonlocal")
        for scope in (*self.scopes, self.tree):
            if name in _parameters(scope):
                raise _NotProven("parameter")
            found = _bindings(scope, name)
            if not found:
                continue
            value = _plain_assignment(found[0], name) if len(found) == 1 else None
            if value is None:
                raise _NotProven("name_not_bound_exactly_once")
            if collection:
                # A collection can change through any other read (append, an alias, a callee).
                reads = [
                    n
                    for n in ast.walk(scope)
                    if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load)
                ]
                if len(reads) != 1 or reads[0] is not node:
                    raise _NotProven("collection_read_elsewhere")
                self.joined(value, depth + 1)
            else:
                self.value(value, depth + 1)
            self.used.add("name")
            self.names[name] = getattr(found[0], "lineno", 0)
            return
        raise _NotProven("name_without_a_binding")

    # --- where the text goes --------------------------------------------------------------

    def container_call(self, call: ast.Call) -> bool:
        """`call` puts its argument into a container: a mutating method, or a method of a name
        bound once to a collection."""
        func = call.func
        if not isinstance(func, ast.Attribute):
            return False
        if func.attr in CONTAINER_METHODS:
            return True
        owner = func.value
        if not isinstance(owner, ast.Name):
            return False
        for scope in (*self.scopes, self.tree):
            found = _bindings(scope, owner.id)
            if not found:
                continue
            value = _plain_assignment(found[0], owner.id) if len(found) == 1 else None
            if isinstance(value, _COLLECTIONS):
                return True
            return (
                isinstance(value, ast.Call)
                and isinstance(value.func, ast.Name)
                and value.func.id in CONTAINER_BUILTINS
                and self.unbound(value.func.id)
            )
        return False

    def logger(self, func: ast.expr) -> str | None:
        """Why the call `func(...)` only writes its argument out, or None."""
        if isinstance(func, ast.Name) and func.id == "print" and self.unbound("print"):
            return "print"
        if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Name):
            return None
        owner = func.value.id
        if owner == "warnings" and func.attr == "warn" and self.module_import("warnings"):
            return "warnings.warn"
        if func.attr not in LOG_METHODS:
            return None
        if owner == "logging" and self.module_import("logging"):
            return "logging." + func.attr
        if self.shared(owner) or any(
            owner in _parameters(s) or _bindings(s, owner) for s in self.scopes
        ):
            return None
        found = _bindings(self.tree, owner)
        value = _plain_assignment(found[0], owner) if len(found) == 1 else None
        if (
            isinstance(value, ast.Call)
            and isinstance(value.func, ast.Attribute)
            and value.func.attr == "getLogger"
            and isinstance(value.func.value, ast.Name)
            and value.func.value.id == "logging"
            and self.module_import("logging")
        ):
            return "logging.getLogger()." + func.attr
        return None

    def destination(self, expression: ast.AST) -> tuple[str, str]:
        """("not_executed" | "argument" | "name", detail), or raise `_NotProven`."""
        parent = self.parents.get(expression)
        if isinstance(parent, ast.keyword):
            parent = self.parents.get(parent)
            if not isinstance(parent, ast.Call):
                raise _NotProven("destination_keyword")
        if isinstance(parent, ast.Compare):
            return NOT_EXECUTED, "compared"
        if isinstance(parent, ast.Call):
            if expression is parent.func:
                raise _NotProven("destination_called")
            holder = self.parents.get(parent)
            if isinstance(holder, ast.Raise) and holder.exc is parent:
                return NOT_EXECUTED, "raised"
            written = self.logger(parent.func)
            if written is not None:
                return NOT_EXECUTED, written
            if self.container_call(parent):
                raise _NotProven("destination_container_method")
            return "argument", ast.unparse(parent.func)[:120]
        if isinstance(parent, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            return "name", self.held_by(parent)
        raise _NotProven("destination_" + type(parent).__name__.lower())

    def held_by(self, statement: ast.Assign | ast.AnnAssign | ast.AugAssign) -> str:
        """The one local name that takes the text; every binding and every read is checked."""
        targets: list[ast.expr] = (
            list(statement.targets) if isinstance(statement, ast.Assign) else [statement.target]
        )
        if len(targets) != 1 or not isinstance(targets[0], ast.Name):
            raise _NotProven("destination_not_one_name")
        if isinstance(statement, ast.AugAssign) and not isinstance(statement.op, ast.Add):
            raise _NotProven("destination_augmented_assignment")
        name = targets[0].id
        if self.in_class_body:
            raise _NotProven("destination_in_class_body")
        if not self.scopes:
            raise _NotProven("destination_module_level_name")
        scope = self.scopes[0]
        if isinstance(scope, ast.Lambda) or name in _parameters(scope) or self.shared(name):
            raise _NotProven("destination_name_is_a_parameter_or_shared")
        own = set(_own_nodes(scope))
        for binding in _bindings(scope, name):
            if binding is statement:
                continue  # the reported expression itself; the caller checks it
            if isinstance(binding, ast.AugAssign):
                if not (isinstance(binding.target, ast.Name) and isinstance(binding.op, ast.Add)):
                    raise _NotProven("destination_name_bound_another_way")
                value: ast.expr | None = binding.value
            else:
                value = _plain_assignment(binding, name)
            if value is None:
                raise _NotProven("destination_name_bound_another_way")
            try:
                self.value(value)
            except _NotProven as reason:
                raise _NotProven(f"destination_name_also_holds_unproven_text:{reason}") from None
        for node in ast.walk(scope):
            if not (
                isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, ast.Load)
            ):
                continue
            if node not in own:
                raise _NotProven("destination_name_read_in_a_nested_scope")
            user = self.parents.get(node)
            if isinstance(user, ast.keyword):
                user = self.parents.get(user)
            if not (isinstance(user, ast.Call) and node is not user.func):
                raise _NotProven("destination_name_read_outside_a_call_argument")
            if self.container_call(user):
                raise _NotProven("destination_name_put_into_a_container")
        return name


def _corners(node: ast.AST) -> tuple[int, int, int, int]:
    """(first line, 0-based column, last line, 0-based end column) of an expression node."""
    line = int(getattr(node, "lineno", 0))
    column = int(getattr(node, "col_offset", 0))
    end_line = int(getattr(node, "end_lineno", None) or line)
    end_column = int(getattr(node, "end_col_offset", None) or 0)
    return line, column, end_line, end_column


def _strings_at(tree: ast.Module, line: int, column: int) -> list[ast.AST]:
    """The string nodes Bandit can mean by (line, column), 1-based column."""
    strings = [(node, _corners(node)) for node in ast.walk(tree) if _is_string(node)]
    exact = [node for node, at in strings if at[0] == line and at[1] == column - 1]
    if exact:
        return exact
    # A multi-line string: the reported line may lie inside it.
    return [node for node, at in strings if at[0] <= line <= at[2]]


def _span(node: ast.AST) -> dict[str, int]:
    line, column, end_line, end_column = _corners(node)
    return {
        "startLine": line,
        "startColumn": column + 1,
        "endLine": end_line,
        "endColumn": end_column + 1,
    }


def sql_text_proof(
    source: str | None, line: int, column: int, tree: ast.Module | None = None
) -> tuple[dict[str, Any] | None, str]:
    """(proof, "") for the B608 alert at (line, column) when its text is proven, else (None, why).

    The proof names the reason (`values_not_data`, `literals_only` or `not_executed`), the region
    of the whole expression, where the text goes, and what the values were shown to be.
    """
    if source is None:
        return None, "source_not_read"
    if tree is None:
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError):
            return None, "source_unparsable"
    prover = _Prover(tree)
    expressions: list[ast.AST] = []
    for string in _strings_at(tree, line, column):
        expression = prover.expression_of(string)
        if expression not in expressions:
            expressions.append(expression)
    if len(expressions) != 1:
        return None, "string_not_located" if not expressions else "string_ambiguous"
    expression = expressions[0]
    prover.enter(expression)
    try:
        kind, detail = prover.destination(expression)
        if kind == NOT_EXECUTED:
            reason = NOT_EXECUTED
        else:
            prover.value(expression)
            reason = LITERALS_ONLY if prover.used <= {"literal"} else VALUES_NOT_DATA
    except _NotProven as why:
        return None, str(why)
    span = _span(expression)
    lines = source.splitlines(keepends=True)
    segment = "".join(lines[span["startLine"] - 1 : span["endLine"]])
    return {
        "id": PROOF_VERSION,
        "reason": reason,
        "expression": span,
        "destination": {"kind": kind, "detail": detail},
        "used": sorted(prover.used),
        "names": dict(sorted(prover.names.items())),
        "source_sha256": hashlib.sha256(segment.encode()).hexdigest(),
    }, ""
