"""Python file-access (CWE-22) and HTML-output (CWE-79) calls shared by tool alerts.

Alerts of several tools are merged into one unit only when their reported regions lie
inside the same located call. The receiver's type is never checked: merging only joins
alerts that already claim the weakness inside that call. The callee lists were fixed
from the synthetic probe in artifacts/py-families/probe/CALLEES.md: a callee is listed
only if a pinned Semgrep rule, Bandit test or CodeQL query reported inside such a call
there. Non-ASCII lines are excluded by the shared SQL locator's span conversion because
the tools count columns differently on those lines.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping

from app.workflows.scans.sql_sites import SqlSite, _span

PATH_LOCATOR_VERSION = "path-call-site-v1"
HTML_LOCATOR_VERSION = "html-call-site-v1"
SINK_KINDS: Mapping[str, str] = {
    PATH_LOCATOR_VERSION: "file-access-call",
    HTML_LOCATOR_VERSION: "html-output-call",
}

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
    {
        "open",
        "read_text",
        "read_bytes",
        "write_text",
        "write_bytes",
        "unlink",
        "mkdir",
        "extractall",
    }
)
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
        "Template",
        "Environment",
        "render_template_string",
        "Response",
    }
)


def _aliases(tree: ast.Module) -> dict[str, str]:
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


def _dotted_name(function: ast.expr, aliases: Mapping[str, str]) -> str | None:
    if isinstance(function, ast.Name):
        return aliases.get(function.id, function.id)
    if isinstance(function, ast.Attribute):
        root = _dotted_name(function.value, aliases)
        if root is not None:
            return f"{root}.{function.attr}"
    return None


def _matches(function: ast.expr, aliases: Mapping[str, str], locator: str) -> bool:
    dotted = _dotted_name(function, aliases)
    if locator == HTML_LOCATOR_VERSION:
        final = dotted.rsplit(".", 1)[-1] if dotted is not None else None
        if final is None and isinstance(function, ast.Attribute):
            final = function.attr
        return final in _HTML_CALLEES
    return (
        dotted in _PATH_CALLEES
        or (
            isinstance(function, ast.Name)
            and dotted is not None
            and (dotted in _PATH_NAMES or dotted.endswith((".send_file", ".send_from_directory")))
        )
        or (isinstance(function, ast.Attribute) and function.attr in _PATH_METHODS)
    )


def _validate_locator(locator: str) -> None:
    if locator not in SINK_KINDS:
        raise ValueError(f"Unknown call-site locator: {locator}")


def locate_call_sites(path: str, text: str, *, locator: str) -> list[SqlSite]:
    """Every matching Python call in source order; raises SyntaxError or ValueError."""
    _validate_locator(locator)
    tree = ast.parse(text, filename=path)
    aliases = _aliases(tree)
    lines = text.splitlines()
    sites: list[SqlSite] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _matches(node.func, aliases, locator):
            span = _span(node, lines)
            if span is not None:
                sites.append({"path": path, "span": span, "callee": ast.unparse(node.func)})
    sites.sort(key=lambda site: (site["span"]["startLine"], site["span"]["startColumn"]))
    return sites


def locate_all(sources: Mapping[str, str], *, locator: str) -> tuple[list[SqlSite], list[str]]:
    """Sites of every file, and the files that did not parse (they have no site)."""
    _validate_locator(locator)
    sites: list[SqlSite] = []
    unparsed: list[str] = []
    for path in sorted(sources):
        try:
            sites.extend(locate_call_sites(path, sources[path], locator=locator))
        except (SyntaxError, ValueError, RecursionError):
            unparsed.append(path)
    return sites, unparsed
