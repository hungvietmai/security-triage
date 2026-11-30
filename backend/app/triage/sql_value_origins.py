"""Classify CWE-89 development units using only syntax and the fixed R1 classes.

Port of artifacts/cwe89-r1/classify_origins_v2_3.py.
SHA-256: ab6c836104f3bb343408f1a055b70042f83e52852f9ff5d0a27470f985dddafa.
No source module is ever imported. H1 summaries follow one call level;
G still checks Bandit delivery.
"""

from __future__ import annotations

import ast
import re
import string
import tokenize
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, cast

SOURCE_SHA256 = "ab6c836104f3bb343408f1a055b70042f83e52852f9ff5d0a27470f985dddafa"
CLASSES = (
    "external",
    "param",
    "unresolved",
    "call_other",
    "config",
    "self_attr",
    "quoted_ident",
    "loop_literal",
    "proven_allowlisted",
    "proven_escaped",
    "const_name",
    "placeholder",
    "numeric",
    "literal",
)
SAFE: Any = {"literal", "numeric", "placeholder", "const_name"}
SUMMARY_SAFE = SAFE | {"loop_literal"}
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
COMPS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
NUMERIC: Any = {"int", "float", "len", "bool", "round", "abs"}
SQL_KEYWORDS: Any = {"sql", "query", "statement", "operation", "stmt"}
PERCENT = re.compile(
    r"%(?:\((?P<key>[^)]+)\))?[#0\- +]*(?P<width>\*|\d+)?"
    r"(?:\.(?P<precision>\*|\d+))?[hlL]?(?P<conv>[%diouxXeEfFgGcrsa])"
)
PLACEHOLDER = re.compile(
    r"(?:\?|%s|%\([A-Za-z_][A-Za-z_0-9]*\)s|:[A-Za-z_][A-Za-z_0-9]*|\$[0-9]+|[ ,])+"
)


def dotted(node: Any) -> Any:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = dotted(node.value)
        return prefix + "." + node.attr if prefix else ""
    return ""


def literal(node: Any) -> Any:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(literal(item) for item in node.elts)
    # A sign is a separate AST node, but still denotes a numeric literal.
    return (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.USub, ast.UAdd))
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, (int, float, complex))
    )


def string_literal(node: Any) -> Any:
    return isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes))


def builder(node: Any) -> Any:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if cast(Any, node.func).attr == "format":
            return True
        if cast(Any, node.func).attr == "join":
            return (
                string_literal(cast(Any, node.func).value)
                or dotted(cast(Any, node.func).value) == "str"
            )
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        return any(string_literal(x) or builder(x) for x in (node.left, node.right))
    return False


def worst(classes: Any) -> Any:
    return min(classes, key=CLASSES.index, default="unresolved")


def position(node: Any) -> Any:
    """Real AST coordinates, or null when no source expression exists."""
    return {
        key: getattr(node, attr, None)
        for key, attr in (
            ("line", "lineno"),
            ("col", "col_offset"),
            ("end_line", "end_lineno"),
            ("end_col", "end_col_offset"),
        )
    }


class OriginalScope:
    """All bindings, including branches/rebindings; nested scopes stay separate."""

    def __init__(self, node: Any) -> None:
        self.node = node
        self.bindings: Any = defaultdict(list)
        self.params: Any = {}
        self.shared: Any = set()
        if isinstance(node, FUNCTIONS):
            args = node.args
            for arg in (
                *args.posonlyargs,
                *args.args,
                *args.kwonlyargs,
                *([args.vararg] if args.vararg else []),
                *([args.kwarg] if args.kwarg else []),
            ):
                self.params[arg.arg] = arg
                self.bindings[arg.arg].append(("param", arg, None))
        children: Any = node.body if isinstance(node, (ast.Module, *FUNCTIONS[:2])) else []
        if isinstance(node, ast.Lambda):
            children = [node.body]
        for child in children:
            self.visit(child)

    def target(self, target: Any, kind: Any, value: Any, owner: Any) -> Any:
        if isinstance(target, ast.Name):
            self.bindings[target.id].append((kind, owner, value))
        elif isinstance(target, (ast.List, ast.Tuple)):
            values = value.elts if isinstance(value, (ast.List, ast.Tuple)) else []
            for index, element in enumerate(target.elts):
                part = (
                    value
                    if kind == "loop"
                    else values[index]
                    if len(values) == len(target.elts)
                    else None
                )
                self.target(element, kind, part, owner)
        elif isinstance(target, ast.Starred):
            self.target(target.value, "other", None, owner)

    def visit(self, node: Any) -> Any:
        if isinstance(node, (*FUNCTIONS, ast.ClassDef)):
            if not isinstance(node, ast.Lambda):
                self.bindings[node.name].append(("other", node, None))
            return
        if isinstance(node, COMPS):
            # Comprehension iteration variables do not bind in the function.
            # Walrus targets do, even inside a comprehension.
            for child in ast.walk(node):
                if isinstance(child, ast.NamedExpr):
                    self.target(child.target, "assign", child.value, child)
            return
        if isinstance(node, ast.Assign):
            for target in node.targets:
                self.target(target, "assign", node.value, node)
        elif isinstance(node, ast.AnnAssign):
            self.target(node.target, "assign", node.value, node)
        elif isinstance(node, ast.NamedExpr):
            self.target(node.target, "assign", node.value, node)
        elif isinstance(node, ast.AugAssign):
            self.target(node.target, "other", None, node)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self.target(node.target, "loop", node.iter, node)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars:
                    self.target(item.optional_vars, "other", None, node)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            self.bindings[node.name].append(("other", node, None))
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                name = alias.asname or (
                    alias.name.split(".")[0] if isinstance(node, ast.Import) else alias.name
                )
                self.bindings[name].append(("other", node, None))
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            self.shared.update(node.names)
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                self.target(target, "other", None, node)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            self.bindings[node.name].append(("other", node, None))
        elif isinstance(node, ast.MatchMapping) and node.rest:
            self.bindings[node.rest].append(("other", node, None))
        for child in ast.iter_child_nodes(node):
            self.visit(child)


class OriginalAnalyzer:
    def __init__(self, source: Any, filename: Any = "<source>") -> None:
        self.source = source
        self.tree = ast.parse(source, filename=filename)
        self.nodes: Any = list(ast.walk(self.tree))
        self.parents = {child: node for node in self.nodes for child in ast.iter_child_nodes(node)}
        self.depths: Any = {}
        self.scopes: Any = {}

    def ancestors(self, node: Any) -> Any:
        while node in self.parents:
            node = self.parents[node]
            yield node

    def scope(self, node: Any) -> Any:
        return next((p for p in self.ancestors(node) if isinstance(p, FUNCTIONS)), self.tree)

    def info(self, scope: Any) -> Any:
        if scope not in self.scopes:
            self.scopes[scope] = Scope(scope)
        return self.scopes[scope]

    def binding(self, name: Any, context: Any) -> Any:
        scope = self.scope(context)
        scopes = [scope] if scope is self.tree else [scope, self.tree]
        for current in scopes:
            info = self.info(current)
            if name in info.shared:
                return current, [("shared", None, None)]
            found = info.bindings.get(name, [])
            if found:
                return current, found
        return scope, []

    def comp_binding(self, node: Any) -> Any:
        if not isinstance(node, ast.Name):
            return None
        current: Any = node
        for parent in self.ancestors(node):
            if isinstance(parent, COMPS):
                # The outer iterable is evaluated outside the comprehension.
                if current is parent.generators[0] or any(
                    current is gen.iter for gen in parent.generators
                ):
                    current = parent
                    continue
                matches = [
                    (gen, gen.iter)
                    for gen in parent.generators
                    if any(
                        isinstance(n, ast.Name) and cast(Any, n).id == node.id
                        for n in ast.walk(gen.target)
                    )
                ]
                if matches:
                    return matches[0][1] if len(matches) == 1 else False
            if isinstance(parent, (*FUNCTIONS, ast.ClassDef)):
                break
            current = parent
        return None

    def text(self, node: Any) -> Any:
        return ast.get_source_segment(self.source, node) or ast.unparse(node)

    def chain(self, node: Any) -> Any:
        """Names along a receiver chain; argument/index expressions are excluded."""
        parts: Any = []
        while isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)):
            if isinstance(node, ast.Attribute):
                parts.append(node.attr)
                node = node.value
            elif isinstance(node, ast.Subscript):
                node = node.value
            else:
                node = node.func
        if isinstance(node, ast.Name):
            parts.append(node.id)
        return list(reversed(parts))

    def external(self, node: Any) -> Any:
        if not isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)):
            return False
        parts = self.chain(node)
        return bool(parts) and (
            parts[0] == "request"
            or parts[:2] in (["flask", "request"], ["self", "request"], ["sys", "argv"])
            or (
                parts[0] == "input"
                and any(
                    isinstance(n, ast.Call) and dotted(n.func) == "input" for n in ast.walk(node)
                )
            )
        )

    def config(self, node: Any) -> Any:
        if not isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)):
            return False
        parts = self.chain(node)
        return bool(parts) and (
            parts[0].lower() in {"config", "conf", "settings", "cfg", "options", "opts", "env"}
            or parts[:2] in (["os", "environ"], ["os", "getenv"])
        )

    def placeholder(self, node: Any, seen: Any = frozenset()) -> Any:
        """Validate emitted tokens, without evaluating repetition counts/iterables."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return not node.value or bool(PLACEHOLDER.fullmatch(node.value))
        if isinstance(node, ast.Name):
            if node.id in seen:
                return False
            _, bindings = self.binding(node.id, node)
            return (
                len(bindings) == 1
                and bindings[0][0] == "assign"
                and bindings[0][2] is not None
                and self.placeholder(bindings[0][2], seen | {node.id})
            )
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return bool(node.elts) and all(self.placeholder(item, seen) for item in node.elts)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return literal(node.elt) and self.placeholder(node.elt, seen)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            return self.placeholder(node.left, seen) or self.placeholder(node.right, seen)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self.placeholder(node.left, seen) and self.placeholder(node.right, seen)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and cast(Any, node.func).attr == "join"
        ):
            if dotted(cast(Any, node.func).value) == "str":
                return len(node.args) == 2 and all(self.placeholder(x, seen) for x in node.args)
            return (
                len(node.args) == 1
                and self.placeholder(cast(Any, node.func).value, seen)
                and self.placeholder(node.args[0], seen)
            )
        return False

    def collection(self, node: Any, seen: Any = frozenset()) -> Any:
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return all(literal(x) for x in node.elts)
        if isinstance(node, ast.Dict):
            return all(
                k is not None and literal(k) and literal(v)
                for k, v in zip(node.keys, node.values, strict=False)
            )
        if isinstance(node, ast.Name) and node.id not in seen:
            _, found = self.binding(node.id, node)
            return (
                len(found) == 1
                and found[0][0] == "assign"
                and found[0][2] is not None
                and self.collection(found[0][2], seen | {node.id})
            )
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and cast(Any, node.func).attr in {"keys", "items"}
            and not node.args
            and not node.keywords
        ):
            return self.dict_collection(cast(Any, node.func).value)
        return False

    def dict_collection(self, node: Any, seen: Any = frozenset()) -> Any:
        if isinstance(node, ast.Dict):
            return self.collection(node)
        if isinstance(node, ast.Name) and node.id not in seen:
            _, found = self.binding(node.id, node)
            return (
                len(found) == 1
                and found[0][0] == "assign"
                and found[0][2] is not None
                and self.dict_collection(found[0][2], seen | {node.id})
            )
        return False

    def parameters_used(self, node: Any, scope: Any, seen: Any = frozenset()) -> Any:
        info = self.info(scope)
        used: Any = set()
        if isinstance(node, ast.Name):
            if node.id in seen or self.comp_binding(node) is not None:
                return used
            bindings = info.bindings.get(node.id, [])
            if len(bindings) != 1:
                return used
            kind, _, value = bindings[0]
            if kind == "param":
                used.add(node.id)
            elif kind == "assign" and value is not None:
                used.update(self.parameters_used(value, scope, seen | {node.id}))
            return used
        if isinstance(node, (*FUNCTIONS, ast.ClassDef)):
            return used
        for child in ast.iter_child_nodes(node):
            used.update(self.parameters_used(child, scope, seen))
        return used

    def param_detail(self, node: Any) -> Any:
        scope = self.scope(node)
        names = self.parameters_used(node, scope)
        if not names:
            return None
        parent = self.parents.get(scope)
        method = isinstance(parent, ast.ClassDef)
        return {
            "function": getattr(scope, "name", "<lambda>"),
            "method": method,
            "private": getattr(scope, "name", "").startswith("_"),
            "parameters": [
                {
                    "name": name,
                    "annotation": ast.unparse(self.info(scope).params[name].annotation)
                    if self.info(scope).params[name].annotation
                    else None,
                }
                for name in sorted(names)
            ],
        }

    def classify(self, node: Any, numeric: Any = False, seen: Any = frozenset()) -> Any:
        if len(seen) > 80:
            return "unresolved", "assignment recursion limit"
        if self.external(node):
            return "external", "external receiver: " + ".".join(self.chain(node))
        if literal(node):
            return "literal", "constant or collection of constants"
        if numeric or (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in NUMERIC
        ):
            return "numeric", "numeric format conversion" if numeric else "numeric call: " + dotted(
                node.func
            )
        if not isinstance(node, ast.Name) and self.placeholder(node):
            return "placeholder", "text contains only placeholder tokens, commas and spaces"
        if isinstance(node, ast.Name):
            comp = self.comp_binding(node)
            scope, bindings = self.binding(node.id, node)
            if comp is None and len(bindings) > 1:
                return "unresolved", "name bound more than once: " + node.id
            if comp is None and len(bindings) == 1 and bindings[0][0] == "assign":
                value = bindings[0][2]
                key = (id(scope), node.id)
                if value is not None and key not in seen:
                    values = self.values(value, seen=seen | {key})
                    if values and all(v["class"] in SAFE for v in values):
                        return "const_name", "single binding: " + node.id
        if isinstance(node, ast.Call):
            callee = self.text(node.func)
            if re.search(r"quote|escape|identifier|ident", callee.rsplit(".", 1)[-1], re.I):
                return "quoted_ident", {"callee": callee}
        if isinstance(node, ast.Name):
            comp = self.comp_binding(node)
            if comp is not None:
                if comp is not False and self.collection(comp):
                    return "loop_literal", "comprehension over a constant collection"
                return "unresolved", "comprehension iterable is not a constant collection"
            _, bindings = self.binding(node.id, node)
            if len(bindings) == 1 and bindings[0][0] == "loop":
                _, owner, iterable = bindings[0]
                if owner in set(self.ancestors(node)) and self.collection(iterable):
                    return "loop_literal", "for loop over a constant collection"
        if isinstance(node, ast.Attribute) and dotted(node).split(".")[0] in {"self", "cls"}:
            return "self_attr", "attribute receiver: " + ".".join(self.chain(node))
        if self.config(node):
            return "config", "configuration receiver: " + ".".join(self.chain(node))
        detail = self.param_detail(node) if isinstance(node, ast.Name) else None
        if detail is not None:
            return "param", detail
        if isinstance(node, (ast.Call, ast.Attribute, ast.Subscript)):
            return "call_other", {"callee": self.text(node.func)} if isinstance(
                node, ast.Call
            ) else "other object attribute or subscript"
        if isinstance(node, ast.Name):
            _, bindings = self.binding(node.id, node)
            return "unresolved", (
                "binding has no specified origin: " if bindings else "name has no binding: "
            ) + node.id
        return "unresolved", "unsupported value syntax: " + type(node).__name__

    def result(self, node: Any, numeric: Any = False, seen: Any = frozenset()) -> Any:
        cls, detail = self.classify(node, numeric, seen)
        return {"text": self.text(node), "class": cls, "detail": detail, **position(node)}

    def format_conversions(self, node: Any) -> Any:
        """Map .format argument positions/names to their literal format specs."""
        template = cast(Any, node.func).value
        if not string_literal(template) or not isinstance(template.value, str):
            return {}
        found: Any = defaultdict(list)
        automatic = 0
        key: Any
        try:
            for _, field, spec, _ in string.Formatter().parse(template.value):
                if field is None:
                    continue
                if not field:
                    key = automatic
                    automatic += 1
                else:
                    first = re.split(r"[.\[]", field, maxsplit=1)[0]
                    key = int(first) if first.isdecimal() else first
                found[key].append(bool(spec and "{" not in spec and spec.endswith(("d", "f", "x"))))
        except ValueError:
            return {}
        return {key: all(specs) for key, specs in found.items()}

    def nested(self, node: Any, numeric: Any = False, seen: Any = frozenset()) -> Any:
        if numeric or self.external(node) or self.placeholder(node):
            return [self.result(node, numeric, seen)]
        if builder(node):
            return self.values(node, seen)
        # Containers can hold nested text builders (notably join generators).
        # Preserve their other elements too, so no emitted value disappears.
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)) and any(
            builder(child) for item in node.elts for child in ast.walk(item)
        ):
            return [value for item in node.elts for value in self.nested(item, seen=seen)]
        if isinstance(node, COMPS) and hasattr(node, "elt") and builder(node.elt):
            return self.nested(node.elt, seen=seen)
        return [self.result(node, seen=seen)]

    def values(self, node: Any, seen: Any = frozenset()) -> Any:
        values: Any = []
        key: Any
        if isinstance(node, ast.JoinedStr):
            for part in node.values:
                if isinstance(part, ast.FormattedValue):
                    spec: Any = part.format_spec
                    spec_text = (
                        "".join(
                            p.value
                            for p in spec.values
                            if isinstance(p, ast.Constant) and isinstance(p.value, str)
                        )
                        if spec
                        else ""
                    )
                    fixed = spec is not None and all(
                        isinstance(p, ast.Constant) for p in spec.values
                    )
                    values.extend(
                        self.nested(
                            part.value, bool(fixed and spec_text.endswith(("d", "f", "x"))), seen
                        )
                    )
                    if spec is not None:
                        for item in spec.values:
                            if isinstance(item, ast.FormattedValue):
                                values.extend(self.nested(item.value, seen=seen))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and builder(node):
            matches = (
                list(PERCENT.finditer(cast(Any, node.left).value))
                if string_literal(node.left) and isinstance(cast(Any, node.left).value, str)
                else []
            )
            matches = [m for m in matches if m.group("conv") != "%"]
            if isinstance(node.right, ast.Dict):
                for key, value in zip(node.right.keys, node.right.values, strict=False):
                    conversions = [
                        m.group("conv")
                        for m in matches
                        if isinstance(key, ast.Constant) and m.group("key") == key.value
                    ]
                    values.extend(
                        self.nested(
                            value, bool(conversions and all(c in "difx" for c in conversions)), seen
                        )
                    )
            else:
                items = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
                conversions = []
                for match in matches:
                    conversions.extend("d" for k in ("width", "precision") if match.group(k) == "*")
                    conversions.append(match.group("conv"))
                for index, value in enumerate(items):
                    numeric = len(conversions) == len(items) and conversions[index] in "difx"
                    values.extend(self.nested(value, numeric, seen))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and builder(node):

            def flatten(part: Any) -> Any:
                if isinstance(part, ast.BinOp) and isinstance(part.op, ast.Add):
                    flatten(part.left)
                    flatten(part.right)
                elif not string_literal(part):
                    values.extend(self.nested(part, seen=seen))

            flatten(node)
        elif isinstance(node, ast.Call) and builder(node):
            args: Any = [*node.args, *(k.value for k in node.keywords)]
            if cast(Any, node.func).attr == "join":
                args = (
                    node.args[1:2] if dotted(cast(Any, node.func).value) == "str" else node.args[:1]
                )
            conversions = (
                self.format_conversions(node) if cast(Any, node.func).attr == "format" else {}
            )
            for index, arg in enumerate(args):
                key = index if index < len(node.args) else node.keywords[index - len(node.args)].arg
                values.extend(self.nested(arg, conversions.get(key, False), seen))
        else:
            return [self.result(node, seen=seen)]
        return values or [
            {
                "text": self.text(node),
                "class": "literal",
                "detail": "string has no interpolated values",
                **position(node),
            }
        ]

    def locate(self, alert: Any, callee: Any = None) -> Any:
        region = alert.get("region") or {}
        line = region.get("startLine")
        if not isinstance(line, int):
            return None, "alert has no start line"
        column = region.get("startColumn", 1) or 1
        candidates: Any = []
        for node in self.nodes:
            if not (getattr(node, "lineno", 0) <= line <= getattr(node, "end_lineno", -1)):
                continue
            if alert.get("tool") == "bandit":
                if not builder(node):
                    continue
                parent = self.parents.get(node)
                if isinstance(parent, ast.FormattedValue) and parent.format_spec is node:
                    continue
            elif alert.get("tool") == "semgrep":
                if not isinstance(node, ast.Call):
                    continue
                name = dotted(node.func)
                last = (
                    cast(Any, node.func).attr
                    if isinstance(node.func, ast.Attribute)
                    else name.rsplit(".", 1)[-1]
                )
                expected = callee.rsplit(".", 1)[-1] if callee else ""
                known = last in {"execute", "executemany", "executescript", "text", "SQL", expected}
                if not known:
                    # Unmapped Semgrep calls can use any callee (fetch, _query,
                    # read_sql_query, ...). A call inside the SQL builder is a
                    # value, not the enclosing execution call. Other nested
                    # calls are arguments/receivers unless they are SQL wrappers.
                    if (
                        callee
                        or builder(node)
                        or any(builder(p) or isinstance(p, ast.Call) for p in self.ancestors(node))
                    ):
                        continue
            else:
                return None, "unsupported alert tool"
            candidates.append(node)
        if not candidates:
            return None, "no qualifying expression contains alert start line"
        ancestors = {p for node in candidates for p in self.ancestors(node)}
        candidates = [node for node in candidates if node not in ancestors]

        def rank(node: Any) -> Any:
            start = node.col_offset if node.lineno == line else 0
            end = node.end_col_offset if node.end_lineno == line else 10**9
            return (
                node.end_lineno - node.lineno,
                not start <= column - 1 < end,
                abs(start - (column - 1)),
                end - start,
                node.lineno,
            )

        expression = min(candidates, key=rank)
        if alert["tool"] == "bandit":
            return expression, ""
        arg = (
            expression.args[0]
            if expression.args
            else next((k.value for k in expression.keywords if k.arg in SQL_KEYWORDS), None)
        )
        if arg is None:
            return None, "SQL call has no positional or recognized keyword argument"
        if isinstance(arg, ast.Call) and dotted(arg.func) in {"text", "sqlalchemy.text", "sql.SQL"}:
            if not arg.args:
                return None, "SQL wrapper has no first argument"
            arg = arg.args[0]
        return arg, ""

    def alert(self, alert: Any, callee: Any = None) -> Any:
        expression, reason = self.locate(alert, callee)
        via_name = False
        if isinstance(expression, ast.Name):
            _, bindings = self.binding(expression.id, expression)
            if len(bindings) == 1 and bindings[0][0] == "assign" and bindings[0][2] is not None:
                expression = bindings[0][2]
                via_name = True
        if expression is None:
            values: Any = [{"text": "", "class": "unresolved", "detail": reason, **position(None)}]
        else:
            values = self.values(expression)
        return {
            "raw_id": alert["raw_id"],
            "expression": {"line": expression.lineno, "kind": type(expression).__name__}
            if expression is not None
            else None,
            "via_name": via_name,
            "values": values,
        }


MUTATORS: Any = {"append", "extend", "insert", "update", "add", "setdefault"}
CONTAINER_METHODS = MUTATORS | {"put", "push"}
QUOTES: Any = {'"', "'", "`"}
LIBRARIES: Any = {
    "psycopg2.sql.Identifier",
    "psycopg.sql.Identifier",
    "psycopg2.extensions.quote_ident",
}


def root_name(node: Any) -> Any:
    while isinstance(node, (ast.Subscript, ast.Attribute)):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


class Scope(OriginalScope):
    def __init__(self, node: Any) -> None:
        self.mutated: Any = set()
        super().__init__(node)

    def mutate(self, target: Any, owner: Any) -> Any:
        name = root_name(target)
        if name:
            self.mutated.add(name)
            # Two markers also exclude mutation of otherwise unbound names.
            self.bindings[name].extend([("mutation", owner, None)] * 2)

    def target(self, target: Any, kind: Any, value: Any, owner: Any) -> Any:
        if isinstance(target, (ast.Subscript, ast.Attribute)):
            self.mutate(target, owner)
        else:
            super().target(target, kind, value, owner)

    def visit(self, node: Any) -> Any:
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and cast(Any, node.func).attr in MUTATORS
        ):
            self.mutate(cast(Any, node.func).value, node)
        if isinstance(node, ast.AugAssign):
            self.mutate(node.target, node)
        if isinstance(node, ast.Delete):
            for target in node.targets:
                self.mutate(target, node)
        if isinstance(node, COMPS):
            for child in ast.walk(node):
                if (
                    isinstance(child, ast.Call)
                    and isinstance(child.func, ast.Attribute)
                    and child.func.attr in MUTATORS
                ):
                    self.mutate(child.func.value, child)
        super().visit(node)


class SourceTree:
    """Lazy, contained AST reads. Import resolution never imports source code."""

    def __init__(self, root: Any) -> None:
        self.root = Path(root).resolve()
        self.cache: Any = {}
        self.paths: Any = None
        self.method_counts: Any = None
        self.method_index_complete = True

    def unique_method(self, name: Any) -> Any:
        """Count defining classes across the tree without importing any file."""
        if self.method_counts is None:
            self.method_counts = Counter()
            paths = self.paths if self.paths is not None else self.root.rglob("*.py")
            for path in paths:
                if not path.resolve().is_relative_to(self.root):
                    continue
                try:
                    with tokenize.open(path) as stream:
                        tree = ast.parse(stream.read(), filename=str(path))
                    for cls in ast.walk(tree):
                        if isinstance(cls, ast.ClassDef):
                            self.method_counts.update(
                                {n.name for n in cls.body if isinstance(n, FUNCTIONS[:2])}
                            )
                except (OSError, UnicodeError, SyntaxError, ValueError, RecursionError):
                    self.method_index_complete = False
        return self.method_index_complete and self.method_counts[name] == 1

    def load(self, path: Any) -> Any:
        path = Path(path).resolve()
        if not path.is_relative_to(self.root):
            return None
        if path not in self.cache:
            try:
                with tokenize.open(path) as stream:
                    self.cache[path] = Analyzer(stream.read(), str(path), self)
            except (OSError, UnicodeError, SyntaxError, ValueError, RecursionError):
                self.cache[path] = None
        return self.cache[path]

    def module(self, name: Any, current: Any, level: Any = 0) -> Any:
        parts = name.split(".") if name else []
        if level:
            base = Path(current).parent
            for _ in range(level - 1):
                base = base.parent
            candidates: Any = [
                base.joinpath(*parts).with_suffix(".py"),
                base.joinpath(*parts) / "__init__.py",
            ]
        else:
            direct: Any = [
                self.root.joinpath(*parts).with_suffix(".py"),
                self.root.joinpath(*parts) / "__init__.py",
            ]
            candidates = [p for p in direct if p.is_file()]
            if not candidates:
                if self.paths is None:
                    self.paths = [
                        p for p in self.root.rglob("*.py") if p.resolve().is_relative_to(self.root)
                    ]
                suffixes: Any = ["/".join(parts) + ".py", "/".join(parts) + "/__init__.py"]
                candidates = [
                    p for p in self.paths if any(p.as_posix().endswith("/" + s) for s in suffixes)
                ]
        candidates = list(
            dict.fromkeys(
                p.resolve()
                for p in candidates
                if p.is_file() and p.resolve().is_relative_to(self.root)
            )
        )
        return self.load(candidates[0]) if len(candidates) == 1 else None


class Analyzer(OriginalAnalyzer):
    def __init__(self, source: Any, filename: Any = "<source>", forest: Any = None) -> None:
        super().__init__(source, filename)
        self.filename = filename
        self.forest = forest
        self.quote_context: Any = {}
        self.additions = frozenset({"H1", "H2", "H3"})
        self.in_summary = False
        self.return_summaries: Any = {}

    def locate(self, alert: Any, callee: Any = None) -> Any:
        expression, reason = super().locate(alert, callee)
        if alert.get("tool") == "bandit":
            while expression is not None and builder(self.parents.get(expression)):
                expression = self.parents[expression]
        return expression, reason

    def argument_call(self, node: Any) -> Any:
        """A direct positional/keyword argument; receiver and starred uses fail."""
        parent = self.parents.get(node)
        if isinstance(parent, ast.keyword) and parent.value is node:
            call = self.parents.get(parent)
            if isinstance(call, ast.Call) and parent in call.keywords:
                return call
        if isinstance(parent, ast.Call) and node in parent.args:
            return parent
        return None

    @staticmethod
    def container_method(call: Any) -> Any:
        return isinstance(call.func, ast.Attribute) and call.func.attr in CONTAINER_METHODS

    def delivery_use_reason(self, node: Any) -> Any:
        """Describe the first unsupported consumer, without following aliases."""
        parent = self.parents.get(node)
        if isinstance(parent, ast.AugAssign):
            return "augmented"
        if builder(parent) or isinstance(parent, ast.FormattedValue):
            return "used_in_string"
        if isinstance(parent, (ast.Return, ast.Yield, ast.YieldFrom)):
            return "returned"
        if isinstance(
            parent,
            (ast.Assign, ast.AnnAssign, ast.NamedExpr, ast.List, ast.Tuple, ast.Set, ast.Dict),
        ):
            return "stored"
        if isinstance(parent, (ast.Attribute, ast.Subscript)):
            if isinstance(parent.ctx, (ast.Store, ast.Del)):
                return "stored"
            if builder(self.parents.get(parent)):
                return "used_in_string"
        if isinstance(parent, COMPS):
            return "stored"
        return "other"

    def delivery_reason(self, expression: Any) -> Any:
        """G: None means delivered. Binding checks reuse F2 without changing it."""
        while builder(self.parents.get(expression)):
            expression = self.parents[expression]
        call = self.argument_call(expression)
        if call is not None:
            return "container_method" if self.container_method(call) else None
        statement = self.parents.get(expression)
        if not (
            isinstance(statement, ast.Assign)
            and statement.value is expression
            and len(statement.targets) == 1
            and isinstance(statement.targets[0], ast.Name)
        ):
            return self.delivery_use_reason(expression)
        name = statement.targets[0].id
        scope = self.scope(expression)
        info = self.info(scope)
        bindings = info.bindings.get(name, [])
        # Prefer the specific F2 cause over a generic multiple-binding reason.
        if any(isinstance(owner, ast.AugAssign) for _, owner, _ in bindings):
            return "augmented"
        if name in info.mutated:
            return "mutated"
        if (
            name in info.shared
            or len(bindings) != 1
            or bindings[0][0] != "assign"
            or bindings[0][1] is not statement
        ):
            return "rebound"
        for node in self.nodes:
            if not (
                isinstance(node, ast.Name)
                and isinstance(node.ctx, ast.Load)
                and node.id == name
                and self.scope(node) is scope
                and self.comp_binding(node) is None
            ):
                continue
            call = self.argument_call(node)
            if call is None:
                return self.delivery_use_reason(node)
            if builder(call):
                return "used_in_string"
            if self.container_method(call):
                return "container_method"
        return None

    def alert(self, alert: Any, callee: Any = None) -> Any:
        result = super().alert(alert, callee)
        expression, _ = self.locate(alert, callee)
        result["delivered"] = expression is not None
        if alert.get("tool") == "bandit":
            result["delivered"] = False
            if expression is not None:
                why = self.delivery_reason(expression)
                result["delivered"] = why is None
                if why is not None:
                    result["values"].append(
                        {
                            "text": self.text(expression),
                            "class": "unresolved",
                            "detail": {"reason": "sql_text_not_delivered", "why": why},
                            **position(expression),
                        }
                    )
        return result

    def import_target(self, name: Any, context: Any) -> Any:
        _, bindings = self.binding(name, context)
        if len(bindings) != 1:
            return None
        owner = bindings[0][1]
        if not isinstance(owner, (ast.Import, ast.ImportFrom)):
            return None
        for alias in owner.names:
            local = alias.asname or (
                alias.name.split(".")[0] if isinstance(owner, ast.Import) else alias.name
            )
            if local == name:
                if isinstance(owner, ast.ImportFrom):
                    return owner.module or "", owner.level, alias.name, "from"
                return alias.name if alias.asname else alias.name.split(".")[0], 0, "", "import"
        return None

    def qualified(self, node: Any) -> Any:
        name = dotted(node)
        if not name:
            return None
        first, *rest = name.split(".")
        target = self.import_target(first, node)
        if target is None:
            return None
        module, level, member, _ = target
        return ".".join(p for p in (module, member, *rest) if p) if not level else None

    def resolve(self, func: Any, seen: Any = frozenset()) -> Any:
        key = (self.filename, dotted(func))
        if key in seen or len(seen) > 16:
            return None
        seen = seen | {key}
        if isinstance(func, ast.Attribute) and dotted(func.value) in {"self", "cls"}:
            cls = next((p for p in self.ancestors(func) if isinstance(p, ast.ClassDef)), None)
            if cls is None:
                return None
            methods = [n for n in cls.body if isinstance(n, FUNCTIONS[:2]) and n.name == func.attr]
            return (self, methods[0]) if len(methods) == 1 else None
        if isinstance(func, ast.Name):
            _, bindings = self.binding(func.id, func)
            if len(bindings) == 1 and isinstance(bindings[0][1], FUNCTIONS[:2]):
                fn = bindings[0][1]
                if self.parents.get(fn) is self.tree:
                    return self, fn
        name = dotted(func)
        if not name or not self.forest:
            return None
        first, *rest = name.split(".")
        target = self.import_target(first, func)
        if target is None:
            return None
        module, level, member, style = target
        if style == "from":
            parts: Any = [member, *rest]
        else:
            parts = rest
        if not parts:
            return None
        module = ".".join([module, *parts[:-1]])
        other = self.forest.module(module, self.filename, level)
        if other is None:
            return None
        found = other.info(other.tree).bindings.get(parts[-1], [])
        if len(found) == 1 and isinstance(found[0][1], FUNCTIONS[:2]):
            return other, found[0][1]
        # Follow a file's explicit re-export, but never arbitrary object chains.
        if len(found) == 1 and isinstance(found[0][1], ast.ImportFrom):
            imported = next(
                (
                    n
                    for n in ast.walk(found[0][1])
                    if isinstance(n, ast.alias) and (n.asname or n.name) == parts[-1]
                ),
                None,
            )
            if imported:
                synthetic = ast.Name(id=parts[-1], ctx=ast.Load())
                other.parents[synthetic] = other.tree
                return other.resolve(synthetic, seen)
        return None

    def pieces(self, node: Any) -> Any:
        """Literal/AST token stream, used for wrap proofs and adjacent quotes."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [node.value]
        if isinstance(node, ast.JoinedStr):
            out: Any = []
            for part in node.values:
                if isinstance(part, ast.FormattedValue):
                    if part.conversion != -1 or part.format_spec is not None:
                        return [node]
                    out.extend(self.pieces(part.value) if builder(part.value) else [part.value])
                else:
                    out.extend(self.pieces(part))
            return out
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self.pieces(node.left) + self.pieces(node.right)
        if (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.Mod)
            and string_literal(node.left)
        ):
            template = cast(Any, node.left).value
            if not isinstance(template, str):
                return [node]
            args = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
            mapping: Any = None
            if isinstance(node.right, ast.Dict):
                mapping = {
                    k.value: v
                    for k, v in zip(node.right.keys, node.right.values, strict=False)
                    if isinstance(k, ast.Constant)
                }
            out, end, index = [], 0, 0
            for match in PERCENT.finditer(template):
                out.append(template[end : match.start()])
                if match.group("conv") == "%":
                    out.append("%")
                elif match.group("conv") != "s" or match.group("width") or match.group("precision"):
                    return [node]
                else:
                    value = (
                        mapping.get(match.group("key"))
                        if mapping is not None
                        else args[index]
                        if index < len(args)
                        else None
                    )
                    if value is None:
                        return [node]
                    index += 1
                    out.extend(self.pieces(value) if builder(value) else [value])
                end = match.end()
            out.append(template[end:])
            if mapping is None and index != len(args):
                return [node]
            return out
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if (
                cast(Any, node.func).attr == "format"
                and string_literal(cast(Any, node.func).value)
                and isinstance(cast(Any, node.func).value.value, str)
            ):
                out, automatic = [], 0
                kwargs = {k.arg: k.value for k in node.keywords}
                try:
                    for text, field, spec, conversion in string.Formatter().parse(
                        cast(Any, node.func).value.value
                    ):
                        out.append(text)
                        if field is None:
                            continue
                        if (
                            spec
                            or conversion
                            or (field and not field.isidentifier() and not field.isdecimal())
                        ):
                            return [node]
                        if not field:
                            value = node.args[automatic]
                            automatic += 1
                        elif field.isdecimal():
                            value = node.args[int(field)]
                        else:
                            value = kwargs[field]
                        out.extend(self.pieces(value) if builder(value) else [value])
                    return out
                except (ValueError, IndexError, KeyError):
                    return [node]
            if (
                cast(Any, node.func).attr == "join"
                and len(node.args) == 1
                and string_literal(cast(Any, node.func).value)
            ):
                seq = node.args[0]
                if isinstance(seq, (ast.List, ast.Tuple)) and isinstance(
                    cast(Any, node.func).value.value, str
                ):
                    out = []
                    for i, item in enumerate(seq.elts):
                        if i:
                            out.append(cast(Any, node.func).value.value)
                        out.extend(self.pieces(item))
                    return out
        return [node]

    @staticmethod
    def merged(parts: Any) -> Any:
        out: Any = []
        for part in parts:
            if isinstance(part, str) and out and isinstance(out[-1], str):
                out[-1] += part
            elif part != "":
                out.append(part)
        return out

    def values(self, node: Any, seen: Any = frozenset()) -> Any:
        parts = self.merged(self.pieces(node))
        saved = self.quote_context.copy()
        for i, part in enumerate(parts):
            if isinstance(part, ast.AST):
                before = parts[i - 1] if i else ""
                after = parts[i + 1] if i + 1 < len(parts) else ""
                quote = before[-1:] if isinstance(before, str) else ""
                if quote in QUOTES and isinstance(after, str) and after.startswith(quote):
                    self.quote_context[part] = quote
        try:
            return super().values(node, seen)
        finally:
            self.quote_context = saved

    def nested(self, node: Any, numeric: Any = False, seen: Any = frozenset()) -> Any:
        parent = self.parents.get(node)
        if (
            isinstance(node, (ast.List, ast.Tuple))
            and isinstance(parent, ast.Call)
            and isinstance(parent.func, ast.Attribute)
            and parent.func.attr == "join"
            and not literal(node)
        ):
            return [value for item in node.elts for value in self.nested(item, seen=seen)]
        return super().nested(node, numeric, seen)

    def statements_before(self, use: Any) -> Any:
        """Only the immediate block and the function's top-level prefix."""
        function = self.scope(use)
        if not isinstance(function, FUNCTIONS[:2]):
            return []
        current = use
        block: Any = None
        while current in self.parents:
            parent = self.parents[current]
            for _field, value in ast.iter_fields(parent):
                if isinstance(value, list) and current in value and isinstance(current, ast.stmt):
                    block = value[: value.index(current)]
                    break
            if block is not None:
                break
            current = parent
        out: Any = list(block or [])
        outer = use
        while self.parents.get(outer) is not function and outer in self.parents:
            outer = self.parents[outer]
        if outer in function.body:
            for stmt in function.body[: function.body.index(outer)]:
                if stmt not in out:
                    out.append(stmt)
        return sorted(out, key=lambda n: (n.lineno, n.col_offset))

    def unchanged_since(self, name: Any, statement: Any, use: Any) -> Any:
        info = self.info(self.scope(use))
        start, end = statement.end_lineno, use.lineno
        for kind, owner, _ in info.bindings.get(name, []):
            if kind == "param":
                continue
            if owner is statement or owner in set(ast.walk(statement)):
                continue
            if owner is not None and start <= getattr(owner, "lineno", 0) <= end:
                return False
        return True

    def constant(self, node: Any, defaults: Any = None) -> Any:
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name) and defaults and node.id in defaults:
            return defaults[node.id]
        if isinstance(node, ast.BinOp):
            left, right = self.constant(node.left, defaults), self.constant(node.right, defaults)
            if isinstance(node.op, ast.Add) and isinstance(left, str) and isinstance(right, str):
                return left + right
            if (
                isinstance(node.op, ast.Mult)
                and isinstance(left, str)
                and type(right) is int
                and 0 <= right <= 2
            ):
                return left * right
        return None

    @staticmethod
    def is_name(node: Any, name: Any) -> Any:
        return isinstance(node, ast.Name) and node.id == name

    def regex(self, call: Any, param: Any) -> Any:
        if (
            not isinstance(call, ast.Call)
            or call.keywords
            or not isinstance(call.func, ast.Attribute)
        ):
            return False
        pattern: Any = None
        mode = call.func.attr
        if mode not in {"match", "fullmatch"}:
            return False
        if (
            self.qualified(call.func) == "re.fullmatch"
            and len(call.args) == 2
            and self.is_name(call.args[1], param)
        ):
            pattern = self.constant(call.args[0])
        elif (
            len(call.args) == 1
            and self.is_name(call.args[0], param)
            and isinstance(call.func.value, ast.Name)
        ):
            name = call.func.value.id
            bindings = self.info(self.tree).bindings.get(name, [])
            # Reject local shadowing and mutated regex objects.
            scope, actual = self.binding(name, call)
            if scope is not self.tree or actual != bindings or len(bindings) != 1:
                return False
            expr = bindings[0][2]
            if (
                isinstance(expr, ast.Call)
                and self.qualified(expr.func) == "re.compile"
                and len(expr.args) == 1
                and not expr.keywords
            ):
                pattern = self.constant(expr.args[0])
        if not isinstance(pattern, str):
            return False
        if mode == "match" and not (
            (pattern.startswith("^") and pattern.endswith("$")) or pattern.endswith("\\Z")
        ):
            return False
        core = pattern[1:] if pattern.startswith("^") else pattern
        if core.endswith("\\Z"):
            core = core[:-2]
        elif core.endswith("$"):
            core = core[:-1]
        # A deliberately small grammar, not Python regex execution.
        atom = r"\[(?:(?:A-Z|a-z|0-9)|[A-Za-z0-9_])+\](?:[+*?]|\{\d+(?:,\d*)?\})?"
        return bool(re.fullmatch("(?:" + atom + ")+", core))

    def good_test(self, test: Any, param: Any) -> Any:
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
            return any(self.good_test(value, param) for value in test.values)
        return self.regex(test, param)

    def bad_test(self, test: Any, param: Any) -> Any:
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
            return any(self.bad_test(value, param) for value in test.values)
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.regex(test.operand, param)
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            if (
                isinstance(test.ops[0], ast.Is)
                and isinstance(test.comparators[0], ast.Constant)
                and test.comparators[0].value is None
            ):
                return self.regex(test.left, param)
            if isinstance(test.ops[0], ast.NotIn) and self.is_name(test.left, param):
                return self.collection(test.comparators[0])
        return False

    @staticmethod
    def raises(body: Any) -> Any:
        # Require a direct raise on every path through the failure block.
        for stmt in body:
            if isinstance(stmt, ast.Raise):
                return True
            if isinstance(stmt, (ast.Return, ast.Break, ast.Continue, ast.Try, ast.With)):
                return False
            if isinstance(stmt, ast.If):
                return Analyzer.raises(stmt.body) and Analyzer.raises(stmt.orelse)
        return False

    def function_nodes(self, fn: Any, kind: Any) -> Any:
        return [n for n in ast.walk(fn) if isinstance(n, kind) and self.scope(n) is fn]

    def parameter_for(self, fn: Any, call: Any) -> Any:
        args: Any = [*fn.args.posonlyargs, *fn.args.args]
        if isinstance(call.func, ast.Attribute) and dotted(call.func.value) in {"self", "cls"}:
            args = args[1:]
        if (
            any(isinstance(value, ast.Starred) for value in call.args)
            or any(keyword.arg is None for keyword in call.keywords)
            or len(call.args) > len(args)
        ):
            return {}
        passed = {p.arg: value for p, value in zip(args, call.args, strict=False)}
        accepted = {p.arg for p in [*args, *fn.args.kwonlyargs]}
        for keyword in call.keywords:
            if keyword.arg not in accepted or keyword.arg in passed:
                return {}
            passed[keyword.arg] = keyword.value
        return passed

    def proof_detail(self, fn: Any, form: Any, callee: Any, **extra: Any) -> Any:
        filename = self.filename
        if self.forest:
            filename = Path(filename).resolve().relative_to(self.forest.root).as_posix()
        return {
            "callee": callee,
            "function": fn.name,
            "file": filename,
            "line": fn.lineno,
            "form": form,
            **extra,
        }

    def exclusive_arm_binding(self, name: Any, use: Any) -> Any:
        """F4/F5 proof bodies only: one preceding assignment in this chain arm.

        Ordinary name classification keeps v2's scope-wide binding count. Here
        every binding must instead belong to a distinct arm of one if chain;
        uses after the chain, conditional assignments and loop-carried bindings
        cannot qualify. Mutation remains disqualifying throughout the scope.
        """
        function = self.scope(use)
        info = self.info(function)
        bindings = info.bindings.get(name, [])
        if (
            not isinstance(function, FUNCTIONS[:2])
            or name in info.shared
            or name in info.mutated
            or len(bindings) < 2
            or any(
                kind != "assign" or not isinstance(owner, (ast.Assign, ast.AnnAssign))
                for kind, owner, _ in bindings
            )
        ):
            return None
        ancestors: Any = list(self.ancestors(use))
        ancestors = ancestors[: ancestors.index(function)]
        if any(isinstance(node, (ast.For, ast.AsyncFor, ast.While)) for node in ancestors):
            return None
        for chain in ancestors:
            if not isinstance(chain, ast.If):
                continue
            parent = self.parents.get(chain)
            if isinstance(parent, ast.If) and parent.orelse == [chain]:
                continue  # Examine an elif only as part of its complete chain.
            arms: Any = []
            branch = chain
            while True:
                arms.append(branch.body)
                if len(branch.orelse) == 1 and isinstance(branch.orelse[0], ast.If):
                    branch = branch.orelse[0]
                else:
                    arms.append(branch.orelse)
                    break
            # Assignment statements must be unconditional within their arm.
            locations = [
                (index, binding)
                for binding in bindings
                for index, arm in enumerate(arms)
                if binding[1] in arm
            ]
            if len(locations) != len(bindings) or len({index for index, _ in locations}) != len(
                bindings
            ):
                continue
            for index, binding in locations:
                arm = arms[index]
                use_statement = next((node for node in [use, *ancestors] if node in arm), None)
                if use_statement is not None and arm.index(binding[1]) < arm.index(use_statement):
                    return binding
        return None

    def return_alias(self, value: Any, ret: Any, seen: Any = frozenset()) -> Any:
        if not isinstance(value, ast.Name) or value.id in seen:
            return value
        info = self.info(self.scope(ret))
        if value.id in info.mutated:
            return value
        bindings = info.bindings.get(value.id, [])
        # The only v2.1 exception to F2/F3 is local to proof-body aliases.
        if len(bindings) > 1:
            binding = self.exclusive_arm_binding(value.id, value)
            if binding is None or binding[2] is None:
                return value
            return self.return_alias(binding[2], ret, seen | {value.id})
        if len(bindings) != 1 or bindings[0][0] != "assign":
            return value
        before = self.statements_before(ret)
        assignments = [
            (owner, expr) for kind, owner, expr in bindings if kind == "assign" and owner in before
        ]
        if len(assignments) != 1 or any(kind != "assign" for kind, _, _ in bindings):
            return value
        owner, expr = assignments[0]
        if expr is None or not self.unchanged_since(value.id, owner, ret):
            return value
        return self.return_alias(expr, ret, seen | {value.id})

    def double_quote(self, value: Any, param: Any, defaults: Any) -> Any:
        if not (
            isinstance(value, ast.Call)
            and isinstance(value.func, ast.Attribute)
            and value.func.attr == "replace"
            and self.is_name(value.func.value, param)
            and len(value.args) == 2
            and not value.keywords
        ):
            return None
        quote = self.constant(value.args[0], defaults)
        doubled = self.constant(value.args[1], defaults)
        return quote if quote in QUOTES and doubled == quote * 2 else None

    def escaper(self, fn: Any, param: Any, defaults: Any) -> Any:
        info = self.info(fn)
        if len(info.bindings.get(param, [])) != 1:
            return None
        returns = self.function_nodes(fn, ast.Return)
        if not returns or not self.terminates(fn.body):
            return None
        forms: Any = []
        for ret in returns:
            value = self.return_alias(ret.value, ret)
            parts = self.merged(self.pieces(value))
            if (
                len(parts) == 3
                and parts[0] in QUOTES
                and parts[-1] == parts[0]
                and isinstance(parts[1], ast.AST)
            ):
                inner = self.return_alias(parts[1], ret)
                if self.double_quote(inner, param, defaults) == parts[0]:
                    forms.append(("F4a", parts[0]))
                    continue
            quote = self.double_quote(value, param, defaults)
            if quote:
                forms.append(("F4c", quote))
                continue
            if self.is_name(value, param):
                parents: Any = []
                for parent in self.ancestors(ret):
                    if parent is fn:
                        break
                    parents.append(parent)
                guarded = any(
                    isinstance(parent, ast.If)
                    and self.good_test(parent.test, param)
                    and any(ret is child or ret in set(ast.walk(child)) for child in parent.body)
                    for parent in parents
                )
                if guarded:
                    forms.append(("F4b", None))
                    continue
            return None
        return forms

    @staticmethod
    def terminates(body: Any) -> Any:
        for stmt in body:
            if isinstance(stmt, (ast.Return, ast.Raise)):
                return True
            if (
                isinstance(stmt, ast.If)
                and Analyzer.terminates(stmt.body)
                and Analyzer.terminates(stmt.orelse)
            ):
                return True
        return False

    def validator(self, fn: Any, param: Any) -> Any:
        if len(self.info(fn).bindings.get(param, [])) != 1:
            return None
        guard = next(
            (
                stmt
                for stmt in fn.body
                if isinstance(stmt, ast.If)
                and self.bad_test(stmt.test, param)
                and self.raises(stmt.body)
            ),
            None,
        )
        if guard is None:
            return None
        returns = self.function_nodes(fn, ast.Return)

        def nothing(value: Any) -> Any:
            return value is None or (isinstance(value, ast.Constant) and value.value is None)

        if any(
            ret.lineno < guard.end_lineno
            or (not nothing(ret.value) and not self.is_name(ret.value, param))
            for ret in returns
        ):
            return None
        # A value-returning validator must return the same input on all normal paths.
        returns_value = (
            bool(returns)
            and all(self.is_name(ret.value, param) for ret in returns)
            and self.terminates(fn.body)
        )
        if returns and not returns_value and any(not nothing(ret.value) for ret in returns):
            return None
        return returns_value

    def validated(self, node: Any) -> Any:
        if not isinstance(node, ast.Name):
            return None
        for stmt in reversed(self.statements_before(node)):
            if not self.unchanged_since(node.id, stmt, node):
                continue
            if (
                isinstance(stmt, ast.If)
                and self.bad_test(stmt.test, node.id)
                and self.raises(stmt.body)
            ):
                return {
                    "callee": "<inline>",
                    "function": getattr(self.scope(node), "name", ""),
                    "file": self.proof_file(),
                    "line": stmt.lineno,
                    "form": "F5",
                }
            call = stmt.value if isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign)) else None
            if not isinstance(call, ast.Call):
                continue
            assignment = isinstance(stmt, (ast.Assign, ast.AnnAssign))
            targets = (
                stmt.targets
                if isinstance(stmt, ast.Assign)
                else [stmt.target]
                if isinstance(stmt, ast.AnnAssign)
                else []
            )
            if assignment and (len(targets) != 1 or not self.is_name(targets[0], node.id)):
                continue
            resolved = self.resolve(call.func)
            if not resolved:
                continue
            other, fn = resolved
            passed = other.parameter_for(fn, call)
            for param, value in passed.items():
                if not self.is_name(value, node.id):
                    continue
                proved = other.validator(fn, param)
                if proved is not None and (not assignment or proved):
                    return other.proof_detail(fn, "F5", self.text(call.func))
        return None

    def proof_file(self) -> Any:
        return (
            Path(self.filename).resolve().relative_to(self.forest.root).as_posix()
            if self.forest
            else self.filename
        )

    def prove_call(self, call: Any, quote: Any) -> Any:
        callee = self.text(call.func)
        if "connection.ops.quote_name" in dotted(call.func):
            return None
        qualified = self.qualified(call.func)
        if qualified in LIBRARIES:
            if call.args or call.keywords:
                return "proven_escaped", {
                    "callee": qualified,
                    "file": "<library>",
                    "line": None,
                    "form": "F7",
                }
            return None
        resolved = self.resolve(call.func)
        if not resolved:
            return None
        other, fn = resolved
        passed = other.parameter_for(fn, call)
        defaults: Any = {}
        positional: Any = [*fn.args.posonlyargs, *fn.args.args]
        for arg, default in zip(
            positional[-len(fn.args.defaults) :], fn.args.defaults, strict=False
        ):
            defaults[arg.arg] = other.constant(default)
        for arg, default in zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=False):
            if default:
                defaults[arg.arg] = other.constant(default)
        for param, expr in passed.items():
            value = self.constant(expr)
            if value is not None:
                defaults[param] = value
            elif param in defaults:
                del defaults[param]
        defaults = {
            name: value
            for name, value in defaults.items()
            if len(other.info(fn).bindings.get(name, [])) == 1
            and other.info(fn).bindings[name][0][0] == "param"
        }
        for param in passed:
            forms = other.escaper(fn, param, defaults)
            if forms and all(
                (form != "F4c" or q == quote) and (quote is None or form == "F4b" or q == quote)
                for form, q in forms
            ):
                detail = other.proof_detail(
                    fn,
                    "+".join(sorted({f for f, _ in forms})),
                    callee,
                    quotes=sorted({q for _, q in forms if q}),
                )
                return "proven_escaped", detail
            if other.validator(fn, param):
                return "proven_allowlisted", other.proof_detail(fn, "F5", callee)
        return None

    def expression_class(self, node: Any, seen: Any = frozenset()) -> Any:
        values = self.values(node, seen)
        cls = worst(v["class"] for v in values)
        details = [v["detail"] for v in values if v["class"] == cls]
        return cls, details[0] if len(details) == 1 else {"proofs": details}

    def summary_resolve(self, func: Any) -> Any:
        resolved = self.resolve(func)
        if resolved is None:
            return None
        other, fn = resolved
        if isinstance(func, ast.Attribute) and dotted(func.value) in {"self", "cls"}:
            if self.forest:
                if not self.forest.unique_method(func.attr):
                    return None
            else:
                classes = [
                    n
                    for n in self.nodes
                    if isinstance(n, ast.ClassDef)
                    and any(isinstance(m, FUNCTIONS[:2]) and m.name == func.attr for m in n.body)
                ]
                if len(classes) != 1:
                    return None
        # Decorated/async/generator functions do not directly return this value.
        if (
            isinstance(fn, ast.AsyncFunctionDef)
            or any(dotted(d) not in {"classmethod", "staticmethod"} for d in fn.decorator_list)
            or other.function_nodes(fn, (ast.Yield, ast.YieldFrom))
        ):
            return None
        return other, fn

    def unconverted_parameter(self, node: Any, seen: Any = frozenset()) -> Any:
        """Close the parameter-count hole in placeholder repetition/iteration."""
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in NUMERIC
        ):
            return False
        if isinstance(node, ast.Name):
            if node in seen:
                return True
            comp = self.comp_binding(node)
            if comp is not None:
                return comp is False or self.unconverted_parameter(comp, seen | {node})
            _, bindings = self.binding(node.id, node)
            if any(kind == "param" for kind, _, _ in bindings):
                return True
            return any(
                value is not None and self.unconverted_parameter(value, seen | {node})
                for _, _, value in bindings
            )
        return any(self.unconverted_parameter(child, seen) for child in ast.iter_child_nodes(node))

    def summarize_call(self, call: Any, arity: Any = None) -> Any:
        resolved = self.summary_resolve(call.func)
        if resolved is None:
            return None
        other, fn = resolved
        key = (fn, arity)
        if key not in other.return_summaries:
            returns = other.function_nodes(fn, ast.Return)
            # A fall-through path returns None, not a proved SQL component.
            valid = bool(returns) and other.terminates(fn.body)
            groups: Any = []
            saved = other.in_summary
            other.in_summary = True
            try:
                for ret in returns:
                    if ret.value is None:
                        valid = False
                        break
                    if arity is not None:
                        if not isinstance(ret.value, ast.Tuple) or len(ret.value.elts) != arity:
                            valid = False
                            break
                        expressions = ret.value.elts
                    else:
                        expressions = [ret.value]
                    classes = [other.expression_class(expr)[0] for expr in expressions]
                    if any(cls not in SUMMARY_SAFE for cls in classes):
                        valid = False
                        break
                    groups.append(classes)
            finally:
                other.in_summary = saved
            other.return_summaries[key] = (
                [
                    worst(group[i] for group in groups)
                    for i in range(arity if arity is not None else 1)
                ]
                if valid and groups
                else None
            )
        classes = other.return_summaries[key]
        if classes is None:
            return None
        detail = other.proof_detail(fn, "H1", self.text(call.func))
        return [
            (cls, dict(detail, **({"element": i} if arity is not None else {})))
            for i, cls in enumerate(classes)
        ]

    def unpacked_call(self, node: Any, bindings: Any) -> Any:
        if len(bindings) != 1 or bindings[0][0] != "assign":
            return None
        _, owner, value = bindings[0]
        if (
            value is not None
            or not isinstance(owner, ast.Assign)
            or not isinstance(owner.value, ast.Call)
        ):
            return None
        for target in owner.targets:
            if not isinstance(target, (ast.Tuple, ast.List)) or not all(
                isinstance(n, ast.Name) for n in target.elts
            ):
                continue
            indices = [i for i, n in enumerate(target.elts) if cast(Any, n).id == node.id]
            if len(indices) == 1:
                summary = self.summarize_call(owner.value, len(target.elts))
                return (
                    summary[indices[0]]
                    if summary is not None
                    else (
                        "call_other",
                        {"callee": self.text(owner.value.func), "reason": "unproved tuple return"},
                    )
                )
        return None

    def classify(self, node: Any, numeric: Any = False, seen: Any = frozenset()) -> Any:
        if len(seen) > 80:
            return "unresolved", "assignment recursion limit"
        enabled = self.additions if not self.in_summary else frozenset()
        if (
            self.in_summary
            and not numeric
            and self.placeholder(node)
            and self.unconverted_parameter(node)
        ):
            return "param", {"reason": "parameter outside numeric conversion"}
        # Preserve v1's precedence for explicit external and numeric expressions.
        if (
            self.external(node)
            or literal(node)
            or numeric
            or (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in NUMERIC
            )
        ):
            return super().classify(node, numeric, seen)
        if isinstance(node, ast.IfExp) and "H3" in enabled:
            arms = [self.expression_class(arm, seen) for arm in (node.body, node.orelse)]
            cls = worst(item[0] for item in arms)
            return cls, {"form": "H3", "arms": [{"class": c, "detail": d} for c, d in arms]}
        if isinstance(node, ast.Call) and not self.in_summary:
            proof = self.prove_call(node, self.quote_context.get(node))
            if proof:
                return proof
            if "H1" in enabled:
                summary = self.summarize_call(node)
                if summary is not None:
                    return summary[0]
                resolved = self.summary_resolve(node.func)
                if resolved is not None:
                    other, fn = resolved
                    return "call_other", other.proof_detail(
                        fn, "H1", self.text(node.func), reason="unproved returns"
                    )
        if isinstance(node, ast.Name):
            proof = self.validated(node)
            if proof:
                return "proven_allowlisted", proof
            if node.id in self.info(self.scope(node)).mutated:
                return "unresolved", "name mutated in scope: " + node.id
            scope, bindings = self.binding(node.id, node)
            key = (id(scope), node.id)
            if self.comp_binding(node) is None and key not in seen:
                if "H1" in enabled:
                    unpacked = self.unpacked_call(node, bindings)
                    if unpacked is not None:
                        return unpacked
                if (
                    "H2" in enabled
                    and len(bindings) > 1
                    and all(
                        kind == "assign" and isinstance(owner, ast.Assign)
                        for kind, owner, value in bindings
                    )
                ):
                    definitions: Any = [
                        self.expression_class(value, seen | {key})
                        if value is not None
                        else (self.unpacked_call(node, [binding]) if "H1" in enabled else None)
                        for binding in bindings
                        for _, _, value in [binding]
                    ]
                    definitions = [
                        item if item is not None else ("unresolved", "unsupported assignment")
                        for item in definitions
                    ]
                    if all(cls in SUMMARY_SAFE for cls, _ in definitions):
                        return worst(cls for cls, _ in definitions), {
                            "form": "H2",
                            "name": node.id,
                            "definitions": [
                                {"class": cls, "detail": detail} for cls, detail in definitions
                            ],
                        }
            if (
                self.comp_binding(node) is None
                and len(bindings) == 1
                and bindings[0][0] == "assign"
                and bindings[0][2] is not None
                and key not in seen
            ):
                value = bindings[0][2]
                saved = self.quote_context.copy()
                if node in self.quote_context:
                    self.quote_context[value] = self.quote_context[node]
                try:
                    values = self.values(value, seen | {key})
                finally:
                    self.quote_context = saved
                classes = [v["class"] for v in values]
                if all(cls in SAFE for cls in classes):
                    return "const_name", "single binding: " + node.id
                if (
                    all(cls in SAFE | {"proven_allowlisted"} for cls in classes)
                    and "proven_allowlisted" in classes
                ):
                    proofs = [v["detail"] for v in values if v["class"] == "proven_allowlisted"]
                    return "proven_allowlisted", proofs[0] if len(proofs) == 1 else {
                        "proofs": proofs
                    }
                cls = worst(classes)
                details = [v["detail"] for v in values if v["class"] == cls]
                return cls, details[0] if len(details) == 1 else {"proofs": details}
        return super().classify(node, numeric, seen)


def classify_unit(unit: Any, analyzer: Any = None, error: Any = None) -> Any:
    alerts: Any = []
    for alert in unit["alerts"]:
        if analyzer is None:
            alerts.append(
                {
                    "raw_id": alert["raw_id"],
                    "expression": None,
                    "via_name": False,
                    "delivered": False,
                    "values": [
                        {
                            "text": "",
                            "class": "unresolved",
                            "detail": error or "source unavailable",
                            **position(None),
                        }
                    ],
                }
            )
        else:
            alerts.append(analyzer.alert(alert, unit.get("callee")))
    return {
        "unit_id": unit["unit_id"],
        "unit_class": worst(v["class"] for a in alerts for v in a["values"]),
        "alerts": alerts,
        "notes": [error] if error else [],
        "version": "origins-v2.3",
    }


def classify_source(source: Any, unit: Any) -> Any:
    """In-memory entry point for synthetic tests."""
    try:
        analyzer = Analyzer(source)
    except (SyntaxError, ValueError, RecursionError) as exc:
        return classify_unit(unit, error="parse failure: " + str(exc))
    return classify_unit(unit, analyzer)


def classify(units: Sequence[Mapping[str, Any]], root: Path) -> list[dict[str, Any]]:
    root = Path(root).resolve()
    cache: Any = {}
    forests: Any = {}
    results: list[dict[str, Any]] = []
    for unit in units:
        source_root = (root / unit["source_root"]).resolve()
        path = (source_root / unit["path"]).resolve()
        # Do not permit traversal outside the explicitly supplied source root.
        if not source_root.is_relative_to(root) or not path.is_relative_to(source_root):
            results.append(classify_unit(unit, error="source path escapes allowed root"))
            continue
        if path not in cache:
            try:
                with tokenize.open(path) as stream:
                    source = stream.read()
                forest = forests.setdefault(source_root, SourceTree(source_root))
                analyzer = Analyzer(source, str(path), forest)
                forest.cache[path] = analyzer
                cache[path] = (analyzer, None)
            except (OSError, SyntaxError, UnicodeError, ValueError, RecursionError) as exc:
                cache[path] = (None, "source read/parse failure: " + str(exc))
        analyzer, error = cache[path]
        result = classify_unit(unit, analyzer, error)
        results.append(result)
    return results
