"""Facts read directly from the snapshot's text for the evidence providers of NEW configurations.

Each function reads a few lines of source as TEXT (nothing is imported or executed) and returns
a versioned proof record in which every fact has one of three states and, when it is proven, the
file and line it was read from. Nothing here is written into a historical record: the proofs
are stored only with the decision of a policy cell (`cell_policy.proofs`).

Minimal scope by design: one call, one function body, one module; a name counts only when its
single plain binding is seen. No inter-procedural reading, no value domains. Whatever these
readers do not recognise is `unknown`, and unknown is never read as safe.

- `argv_channels` (`argv-inputs-v2`): the `cwd`, `stdin` and `input` of the call a constant
  argument-list proof (rule G8) is about. Per channel: `not_passed` (the process inherits the
  working directory or the standard input of its parent: not a proven value), `unknown` (passed
  but not a constant, or the call could not be read again), `proven` (a constant, with its line).
- `path_normalisation` (`path-normalisation-v1`): for a Python path sink, which normalisation
  the value at the sink went through (`link_resolving`, `lexical`, `unknown`) and whether the
  root it is compared with is `absolute`, `relative` or `unknown`.
- `upload_destinations` (`upload-destination-v1`): for JavaScript, where every multer upload
  destination of the snapshot starts (`absolute`, `relative`, `unknown`) and whether one reads
  the process environment.
- `sql_environment_values` (`sql-environment-values-v1`): whether every value a SQL call's text
  takes from outside its literals is read from the process environment.
"""

from __future__ import annotations

import ast
import hashlib
import re
from collections.abc import Mapping, Sequence
from typing import Any, Final

from app.triage.sinks_python import locate_python_sinks

ARGV_INPUTS: Final = "argv-inputs-v2"
PATH_NORMALISATION: Final = "path-normalisation-v1"
UPLOAD_DESTINATION: Final = "upload-destination-v1"
SQL_ENVIRONMENT: Final = "sql-environment-values-v1"

NOT_PASSED: Final = "not_passed"
UNKNOWN: Final = "unknown"
PROVEN: Final = "proven"
CHANNELS: Final = ("cwd", "stdin", "input")
INHERITED: Final = "inherited from the parent process: not a proven value"

LINK_RESOLVING: Final = "link_resolving"
LEXICAL: Final = "lexical"
ABSOLUTE: Final = "absolute"
RELATIVE: Final = "relative"

_ABSOLUTE = re.compile(r"^(?:/|\\\\|[A-Za-z]:[\\/])")
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _not_read(proof_id: str, reason: str) -> dict[str, Any]:
    return {"id": proof_id, "not_read": reason}


def _stdlib_subprocess_names(tree: ast.Module) -> tuple[frozenset[str], frozenset[str]]:
    """Names bound ONLY by the import of the standard `subprocess` module or of its `DEVNULL`.

    A name counts only when its single binding in the file is that import; any other binding
    (assignment, definition, parameter, loop, `with`, another import) leaves it unknown.
    """
    bindings: dict[str, list[str]] = {}

    def bind(name: str, how: str) -> None:
        bindings.setdefault(name, []).append(how)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bind((alias.asname or alias.name).split(".")[0], f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                bind(alias.asname or alias.name, f"from {node.module} import {alias.name}")
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            bind(node.id, "store")
        elif isinstance(node, ast.arg):
            bind(node.arg, "parameter")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bind(node.name, "definition")
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bind(node.name, "except")
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for name in node.names:
                bind(name, "declaration")
    modules = frozenset(name for name, how in bindings.items() if how == ["import subprocess"])
    devnull = frozenset(
        name for name, how in bindings.items() if how == ["from subprocess import DEVNULL"]
    )
    return modules, devnull


def _constant_input(text: str, names: tuple[frozenset[str], frozenset[str]]) -> bool:
    """A string or bytes literal, or the real `subprocess.DEVNULL`.

    Not an integer (`stdin=-1` is PIPE, `-3` is DEVNULL: the caller then writes to the child),
    and not a bare `DEVNULL` unless it is the name imported from the standard module.
    """
    modules, devnull = names
    stripped = text.strip()
    if stripped in devnull:
        return True
    module, _, attribute = stripped.partition(".")
    if attribute == "DEVNULL" and module in modules:
        return True
    try:
        value = ast.literal_eval(stripped)
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        return False
    return isinstance(value, (str, bytes))


def _exact_span_text(source: str, span: Mapping[str, Any]) -> str | None:
    """The text of the call's own span, as the literal-command proof hashes it (ASCII lines)."""
    lines = source.splitlines(keepends=True)
    a, b = int(span["startLine"]), int(span["endLine"])
    if a < 1 or b > len(lines) or any(not lines[i - 1].isascii() for i in range(a, b + 1)):
        return None
    start_column, end_column = int(span["startColumn"]), int(span["endColumn"])
    if start_column > len(lines[a - 1]) + 1 or end_column > len(lines[b - 1]) + 1:
        return None
    text = "".join(lines[a - 1 : b])
    end = sum(len(line) for line in lines[a - 1 : b - 1]) + end_column - 1
    return text[start_column - 1 : end]


def argv_channels(
    proof: Mapping[str, Any] | None,
    path: str | None,
    source: str | None,
    *,
    exact_span: bool = False,
) -> dict[str, Any]:
    """`argv-inputs-v2` for the call a stored proof is about.

    The proof is `constant_argv_v1` (rule G8, whose hash covers the call's lines) or, with
    `exact_span`, `whole_command_literal_v1` (rule G2, whose hash covers the call's own span).
    """
    span = proof.get("sink_span") if proof is not None else None
    if proof is None or not isinstance(span, Mapping):
        return _not_read(ARGV_INPUTS, "proof_not_stored")
    if path is None or source is None:
        return _not_read(ARGV_INPUTS, "source_not_available")
    try:
        first, last = int(span["startLine"]), int(span["endLine"])
        segment = (
            _exact_span_text(source, span)
            if exact_span
            else "".join(source.splitlines(keepends=True)[first - 1 : last])
        )
    except (KeyError, TypeError, ValueError):
        return _not_read(ARGV_INPUTS, "proof_not_readable")
    if segment is None or hashlib.sha256(segment.encode()).hexdigest() != proof.get(
        "source_sha256"
    ):
        return _not_read(ARGV_INPUTS, "source_differs_from_the_proof")
    try:
        sinks = locate_python_sinks(path, source)
    except (SyntaxError, ValueError, RecursionError):
        return _not_read(ARGV_INPUTS, "source_unparsable")
    sink = next(
        (
            found
            for found in sinks
            if dict(found["span"]) == dict(span) and found["sink_kind"] == proof.get("sink_kind")
        ),
        None,
    )
    if sink is None:
        return _not_read(ARGV_INPUTS, "call_not_located")
    try:
        names = _stdlib_subprocess_names(ast.parse(source))
    except (SyntaxError, ValueError, RecursionError):
        return _not_read(ARGV_INPUTS, "source_unparsable")
    channels: dict[str, dict[str, Any]] = {}
    for name in CHANNELS:
        argument = next((a for a in sink["args"] if a["keyword"] == name), None)
        if argument is None:
            channels[name] = {"state": NOT_PASSED, "consequence": INHERITED}
        elif _constant_input(argument["text"], names):
            channels[name] = {
                "state": PROVEN,
                "text": argument["text"],
                "path": path,
                "line": argument["span"]["startLine"],
            }
        else:
            channels[name] = {
                "state": UNKNOWN,
                "reason": "passed, not a constant",
                "path": path,
                "line": argument["span"]["startLine"],
            }
    return {
        "id": ARGV_INPUTS,
        "path": path,
        "sink_span": dict(span),
        "source_sha256": proof.get("source_sha256"),
        "channels": channels,
    }


# --------------------------------------------------------------------- Python path sinks


def _single_binding(scope: ast.AST, name: str) -> ast.expr | None:
    """The value of the one plain assignment that binds `name` in `scope`, else None."""
    values: list[ast.expr] = []
    for node in ast.walk(scope):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                stored = [n for n in ast.walk(target) if isinstance(n, ast.Name)]
                if any(n.id == name for n in stored):
                    if not (isinstance(target, ast.Name) and len(node.targets) == 1):
                        return None
                    values.append(node.value)
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign, ast.NamedExpr)):
            target = node.target
            if isinstance(target, ast.Name) and target.id == name:
                return None
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            if any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(node.target)):
                return None
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None and any(
                    isinstance(n, ast.Name) and n.id == name for n in ast.walk(item.optional_vars)
                ):
                    return None
        elif isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            return None
        elif isinstance(node, ast.arg) and node.arg == name:
            return None
    return values[0] if len(values) == 1 else None


def _module_is(tree: ast.Module, name: str) -> bool:
    """True when `name` is bound only by a top-level `import name`."""
    imported = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if (alias.asname or alias.name.split(".")[0]) == name:
                    if alias.name != name or alias.asname not in (None, name):
                        return False
                    imported = True
        elif isinstance(node, ast.ImportFrom):
            if any((alias.asname or alias.name) == name for alias in node.names):
                return False
        elif isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, ast.Store):
            return False
        elif isinstance(node, ast.arg) and node.arg == name:
            return False
    return imported


def _dotted(node: ast.AST) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return ".".join([node.id, *reversed(parts)])
    return None


def _normalisation_of(value: ast.expr, os_is_module: bool) -> str:
    if not isinstance(value, ast.Call):
        return UNKNOWN
    called = _dotted(value.func)
    if os_is_module and called == "os.path.realpath":
        return LINK_RESOLVING
    if os_is_module and called in {"os.path.abspath", "os.path.normpath"}:
        return LEXICAL
    if (
        isinstance(value.func, ast.Attribute)
        and value.func.attr == "resolve"
        and isinstance(value.func.value, ast.Call)
        and _dotted(value.func.value.func) in {"Path", "pathlib.Path"}
    ):
        return LINK_RESOLVING
    return UNKNOWN


def _root_literal(node: ast.expr, scopes: Sequence[ast.AST]) -> tuple[str, int] | None:
    """The string a root expression stands for and the line it was read from, else None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value, node.lineno
    if isinstance(node, ast.Name):
        for scope in scopes:
            value = _single_binding(scope, node.id)
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                return value.value, value.lineno
    return None


def _compared_root(func: ast.AST, name: str) -> ast.expr | None:
    """The root in `name.startswith(ROOT + sep)` or `commonpath([ROOT, name]) == ROOT`."""
    for node in ast.walk(func):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "startswith"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == name
            and len(node.args) == 1
        ):
            argument = node.args[0]
            if isinstance(argument, ast.BinOp) and isinstance(argument.op, ast.Add):
                return argument.left
            if (
                isinstance(argument, ast.Call)
                and _dotted(argument.func) == "os.path.join"
                and len(argument.args) == 2
            ):
                return argument.args[0]
        if (
            isinstance(node, ast.Compare)
            and len(node.ops) == 1
            and isinstance(node.ops[0], ast.Eq)
            and isinstance(node.left, ast.Call)
            and _dotted(node.left.func) == "os.path.commonpath"
            and len(node.left.args) == 1
            and isinstance(node.left.args[0], (ast.List, ast.Tuple))
            and any(isinstance(e, ast.Name) and e.id == name for e in node.left.args[0].elts)
        ):
            return node.comparators[0]
    return None


def path_normalisation(unit: Mapping[str, Any] | None, source: str | None) -> dict[str, Any]:
    """`path-normalisation-v1` for the path sink of `unit` (module docstring)."""
    path = unit.get("path") if unit is not None else None
    span = (unit.get("sink_span") or unit.get("reported_region") or {}) if unit else {}
    first = span.get("startLine")
    if not isinstance(path, str) or source is None or not isinstance(first, int):
        return _not_read(PATH_NORMALISATION, "source_not_available")
    end = span.get("endLine")
    last: int = end if isinstance(end, int) else first
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return _not_read(PATH_NORMALISATION, "source_unparsable")
    functions = [
        node
        for node in ast.walk(tree)
        if isinstance(node, _FUNCTIONS) and node.lineno <= first <= (node.end_lineno or node.lineno)
    ]
    if not functions:
        return _not_read(PATH_NORMALISATION, "sink_not_in_a_function")
    func = max(functions, key=lambda node: node.lineno)
    # The names handed to a call on the sink's lines: the values that reach the file access.
    names = sorted(
        {
            argument.id
            for node in ast.walk(func)
            if isinstance(node, ast.Call) and first <= node.lineno <= last
            for argument in [*node.args, *(k.value for k in node.keywords)]
            if isinstance(argument, ast.Name)
        }
    )
    os_is_module = _module_is(tree, "os")
    normalisation: dict[str, Any] = {"state": UNKNOWN}
    root: dict[str, Any] = {"state": UNKNOWN}
    kinds = {}
    for name in names:
        value = _single_binding(func, name)
        if value is not None:
            kinds[name] = (_normalisation_of(value, os_is_module), value.lineno)
    if names and len(kinds) == len(names) and len({kind for kind, _ in kinds.values()}) == 1:
        kind, line = next(iter(kinds.values()))
        if kind != UNKNOWN:
            normalisation = {"state": kind, "path": path, "line": line, "names": names}
    if normalisation["state"] != UNKNOWN and len(names) == 1:
        compared = _compared_root(func, names[0])
        literal = _root_literal(compared, (func, tree)) if compared is not None else None
        if literal is not None:
            text, line = literal
            root = {
                "state": ABSOLUTE if _ABSOLUTE.match(text) else RELATIVE,
                "path": path,
                "line": line,
                "text": text,
            }
    return {"id": PATH_NORMALISATION, "path": path, "normalisation": normalisation, "root": root}


# --------------------------------------------------------------------- JavaScript uploads

_MULTER = re.compile(r"\b(?:multer|diskStorage)\s*\(")
_KEY = re.compile(r"\b(?:dest|destination)\s*:\s*")
_MODULE_DIR = re.compile(
    r"^path\.(?:join|resolve)\(\s*__dirname\s*(?:,\s*(?:\"[^\"\\]*\"|'[^'\\]*')\s*)*\)$"
)
_STRING = re.compile(r"^(?:\"([^\"\\]*)\"|'([^'\\]*)')$")


def _balanced(text: str, start: int) -> str | None:
    """The text between the parenthesis at `start` and its match, strings respected."""
    depth, quote, index = 0, None, start
    while index < len(text):
        char = text[index]
        if quote is not None:
            if char == "\\":
                index += 1
            elif char == quote:
                quote = None
        elif char in "\"'`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                return text[start + 1 : index]
        index += 1
    return None


def _value(text: str) -> str:
    """The expression that starts `text`, up to the next comma or closing brace at depth 0."""
    depth, quote = 0, None
    for index, char in enumerate(text):
        if quote is not None:
            if char == quote and text[index - 1] != "\\":
                quote = None
        elif char in "\"'`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return text[:index].strip()
            depth -= 1
        elif char == "," and depth == 0:
            return text[:index].strip()
    return text.strip()


def upload_destinations(files: Mapping[str, str]) -> dict[str, Any]:
    """`upload-destination-v1` over the JavaScript and TypeScript text of the snapshot."""
    found: list[dict[str, Any]] = []
    for path in sorted(files):
        text = files[path]
        for match in _MULTER.finditer(text):
            arguments = _balanced(text, match.end() - 1)
            line = text.count("\n", 0, match.start()) + 1
            if arguments is None:
                found.append({"state": UNKNOWN, "path": path, "line": line, "reason": "unreadable"})
                continue
            keys = list(_KEY.finditer(arguments))
            if not keys:
                if match.group(0).startswith("multer") and "storage" not in arguments:
                    # No destination: multer keeps the upload in memory or the caller's storage.
                    found.append(
                        {"state": UNKNOWN, "path": path, "line": line, "reason": "no destination"}
                    )
                continue
            for key in keys:
                value = _value(arguments[key.end() :])
                entry: dict[str, Any] = {"path": path, "line": line, "text": value[:120]}
                literal = _STRING.match(value)
                if "process.env" in value:
                    entry.update(state=UNKNOWN, environment=True, reason="reads the environment")
                elif _MODULE_DIR.match(value):
                    entry.update(state=ABSOLUTE, environment=False, origin="module directory")
                elif literal is not None:
                    text_value = (
                        literal.group(1) if literal.group(1) is not None else literal.group(2)
                    )
                    entry.update(
                        state=ABSOLUTE if _ABSOLUTE.match(text_value) else RELATIVE,
                        environment=False,
                        origin="literal",
                    )
                else:
                    entry.update(state=UNKNOWN, reason="not a literal or a module-directory path")
                found.append(entry)
    states = {entry["state"] for entry in found}
    if not found or UNKNOWN in states:
        state = UNKNOWN
    elif RELATIVE in states:
        state = RELATIVE
    else:
        state = ABSOLUTE
    environment: bool | None
    if not found or any("environment" not in entry for entry in found):
        environment = None
    else:
        environment = any(entry["environment"] for entry in found)
    return {
        "id": UPLOAD_DESTINATION,
        "destination_root": {"state": state},
        "reads_environment": environment,
        "destinations": found,
    }


# --------------------------------------------------------------------- SQL values

_TEXT_BUILDERS = (ast.BinOp, ast.JoinedStr, ast.FormattedValue, ast.Tuple, ast.Constant)


def _environment_read(node: ast.AST) -> bool:
    if isinstance(node, ast.Subscript):
        return _dotted(node.value) == "os.environ"
    if isinstance(node, ast.Call):
        return _dotted(node.func) in {"os.environ.get", "os.getenv"} and all(
            isinstance(argument, ast.Constant) for argument in node.args
        )
    return False


def _leaves(node: ast.AST) -> list[ast.AST]:
    if isinstance(node, ast.Constant):
        return []
    if isinstance(node, ast.BinOp):
        return [*_leaves(node.left), *_leaves(node.right)]
    if isinstance(node, ast.JoinedStr):
        return [leaf for value in node.values for leaf in _leaves(value)]
    if isinstance(node, ast.FormattedValue):
        return _leaves(node.value)
    if isinstance(node, ast.Tuple):
        return [leaf for element in node.elts for leaf in _leaves(element)]
    return [node]


def sql_environment_values(
    unit: Mapping[str, Any] | None, source: str | None
) -> dict[str, Any] | None:
    """`sql-environment-values-v1`: the proof when EVERY value the SQL text of the unit's call
    takes from outside its literals is read from the process environment; else None."""
    path = unit.get("path") if unit is not None else None
    span = (unit.get("sink_span") or {}) if unit else {}
    first = span.get("startLine")
    if not isinstance(path, str) or source is None or not isinstance(first, int):
        return None
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return None
    if not _module_is(tree, "os"):
        return None
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and node.lineno == first and node.args
    ]
    if not calls:
        return None
    # The outermost call that starts on the line: the SQL call; calls inside it are its values.
    call = min(calls, key=lambda node: node.col_offset)
    if not isinstance(call.args[0], _TEXT_BUILDERS):
        return None
    leaves = _leaves(call.args[0])
    if not leaves or not all(_environment_read(leaf) for leaf in leaves):
        return None
    return {
        "id": SQL_ENVIRONMENT,
        "path": path,
        "values": [
            {
                "state": PROVEN,
                "origin": "process environment",
                "path": path,
                "line": getattr(leaf, "lineno", None),
            }
            for leaf in leaves
        ],
    }
