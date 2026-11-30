"""Constant-origin proofs for the path (P22) and HTML (P79) arguments of located calls.

Selected expressions go through const-origin-v1's _Prover so the accepted forms are exactly
those of const-origin-v1. That includes sys.executable, an installation path (A-OP), as well
as its constant formatting, containers and single-binding rules. No source is executed and
this module performs no I/O.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence
from typing import Any

from app.triage.const_origin import _call_at, _NotConstant, _Prover
from app.triage.types import Span

VALUE_PROOF_VERSION = "value-origin-v1"
FAMILIES = ("path-traversal", "cross-site-scripting")

_PATH_KEYWORDS = ("file", "path", "filename", "name", "src", "dst")
_HTML_KEYWORDS = ("content", "body", "html", "source", "response")
_TWO_PATHS = frozenset({"shutil.copy", "shutil.copyfile", "shutil.move", "os.rename"})
_PATH_CALLEES = frozenset(
    {
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "os.rename",
        "os.mkdir",
        "os.makedirs",
        "os.listdir",
        "os.scandir",
        "os.stat",
        "os.chmod",
        "os.open",
        "os.path.exists",
        "os.path.isfile",
        "shutil.copy",
        "shutil.copyfile",
        "shutil.move",
        "shutil.rmtree",
        "io.open",
        "builtins.open",
        "codecs.open",
        "flask.send_file",
        "flask.send_from_directory",
    }
)
_PATH_NAMES = frozenset({"open", "send_file", "send_from_directory"})
_PATH_METHODS = frozenset(
    {"open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink", "mkdir"}
)
_PATH_CONSTRUCTORS = frozenset({"Path", "pathlib.Path", "PurePath", "pathlib.PurePath"})
_HTML_CALLEES = frozenset(
    {
        "HttpResponse",
        "HttpResponseBadRequest",
        "HttpResponseNotFound",
        "HttpResponseForbidden",
        "HttpResponseServerError",
        "mark_safe",
        "SafeString",
        "SafeText",
        "format_html",
        "make_response",
        "Markup",
        "render_template_string",
        "Response",
    }
)


def _aliases(tree: ast.Module) -> dict[str, str]:
    """Use the import resolution of call-site-v1, without importing workflows."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for name in node.names:
                root = name.name.split(".")[0]
                aliases[name.asname or root] = name.name if name.asname else root
        elif isinstance(node, ast.ImportFrom):
            for name in node.names:
                aliases[name.asname or name.name] = (
                    f"{node.module}.{name.name}" if node.module else name.name
                )
    return aliases


def _dotted_name(node: ast.expr, aliases: Mapping[str, str]) -> str | None:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        root = _dotted_name(node.value, aliases)
        if root is not None:
            return f"{root}.{node.attr}"
    return None


def _argument(call: ast.Call, position: int, keywords: Sequence[str]) -> ast.expr | None:
    if len(call.args) > position:
        value = call.args[position]
        return None if isinstance(value, ast.Starred) else value
    # An earlier unpacking can supply this position at runtime.
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        return None
    named = [kw.value for kw in call.keywords if kw.arg in keywords]
    return named[0] if len(named) == 1 else None


def _arguments(
    call: ast.Call, family: str, aliases: Mapping[str, str]
) -> tuple[list[ast.expr] | None, str, str]:
    dotted = _dotted_name(call.func, aliases)
    final = dotted.rsplit(".", 1)[-1] if dotted is not None else ""
    if not final and isinstance(call.func, ast.Attribute):
        final = call.func.attr
    kind = dotted or final
    if family == "cross-site-scripting":
        if final not in _HTML_CALLEES:
            return None, "call_not_covered", kind
        value = _argument(call, 0, _HTML_KEYWORDS)
        return ([value], "", kind) if value is not None else (None, "argument_not_found", kind)
    if family != "path-traversal" or final == "extractall":
        return None, "call_not_covered", kind
    if dotted in _TWO_PATHS:
        src = _argument(call, 0, ("src",))
        dst = _argument(call, 1, ("dst",))
        if src is None or dst is None:
            return None, "argument_not_found", kind
        return [src, dst], "", kind
    direct = dotted in _PATH_CALLEES or (
        isinstance(call.func, ast.Name)
        and dotted is not None
        and (dotted in _PATH_NAMES or dotted.endswith((".send_file", ".send_from_directory")))
    )
    if direct:
        value = _argument(call, 0, _PATH_KEYWORDS)
        return ([value], "", kind) if value is not None else (None, "argument_not_found", kind)
    if isinstance(call.func, ast.Attribute) and call.func.attr in _PATH_METHODS:
        receiver = call.func.value
        if (
            isinstance(receiver, ast.Call)
            and _dotted_name(receiver.func, aliases) in _PATH_CONSTRUCTORS
            and not any(isinstance(arg, ast.Starred) for arg in receiver.args)
            and all(kw.arg is not None for kw in receiver.keywords)
        ):
            values = [*receiver.args, *(kw.value for kw in receiver.keywords)]
            if values:
                return values, "", kind
        return None, "argument_not_found", kind
    return None, "call_not_covered", kind


def value_origin_proof(
    site: Mapping[str, Any],
    source: str | None,
    *,
    family: str,
    tree: ast.Module | None = None,
) -> tuple[dict[str, Any] | None, str]:
    """Prove a located call's selected path or HTML expressions constant, or return a reason."""
    if source is None:
        return None, "call_not_located"
    if tree is None:
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError):
            return None, "source_unparsable"
    region = site.get("span")
    if not isinstance(region, Mapping):
        return None, "call_not_located"
    corners = ("startLine", "startColumn", "endLine", "endColumn")
    if any(type(region.get(key)) is not int or region[key] < 1 for key in corners):
        return None, "call_not_located"
    span: Span = {
        "startLine": region["startLine"],
        "startColumn": region["startColumn"],
        "endLine": region["endLine"],
        "endColumn": region["endColumn"],
    }
    call = _call_at(tree, span)
    if call is None:
        return None, "call_not_located"
    arguments, reason, kind = _arguments(call, family, _aliases(tree))
    if arguments is None:
        return None, reason
    prover = _Prover(tree, call)
    try:
        prover.prove(arguments)
    except _NotConstant as error:
        return None, str(error)
    return {
        "id": VALUE_PROOF_VERSION,
        "family": family,
        "call_kind": kind,
        "span": dict(span),
        "arguments": len(arguments),
        "forms": sorted(prover.forms),
        "names": dict(sorted(prover.names.items())),
        "literal_at_the_call": not prover.names and not prover.forms,
    }, ""
