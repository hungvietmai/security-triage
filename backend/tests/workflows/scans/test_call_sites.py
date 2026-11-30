"""Call regions shared by file-access and HTML-output alerts, using synthetic Python only."""

import pytest

from app.triage.types import Span
from app.workflows.scans.call_sites import (
    HTML_LOCATOR_VERSION,
    PATH_LOCATOR_VERSION,
    SINK_KINDS,
    locate_all,
    locate_call_sites,
)
from app.workflows.scans.sql_sites import site_of


def _span(line: int, start: int, end_line: int, end: int) -> Span:
    return {"startLine": line, "startColumn": start, "endLine": end_line, "endColumn": end}


def test_locator_versions_name_the_sink_kinds() -> None:
    assert SINK_KINDS == {
        "path-call-site-v1": "file-access-call",
        "html-call-site-v1": "html-output-call",
    }


@pytest.mark.parametrize(
    "callee",
    [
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
        "codecs.open",
        "flask.send_file",
        "flask.send_from_directory",
        "open",
        "send_file",
        "send_from_directory",
        "x.open",
        "x.read_text",
        "x.read_bytes",
        "x.write_text",
        "x.write_bytes",
        "x.unlink",
        "x.mkdir",
        "x.extractall",
        "get_path().read_text",
        "paths[0].write_bytes",
        "archives[0].extractall",
    ],
)
def test_path_calls_have_their_source_callee_and_full_span(callee: str) -> None:
    expression = f"{callee}(p)"
    assert locate_call_sites("a.py", f"result = {expression}\n", locator=PATH_LOCATOR_VERSION) == [
        {"path": "a.py", "span": _span(1, 10, 1, 10 + len(expression)), "callee": callee}
    ]


@pytest.mark.parametrize(
    "expression",
    [
        "os.path.join(base, p)",
        "os.path.normpath(p)",
        "pathlib.Path(p)",
        "x.remove(p)",
        "x.copy()",
        "archive.extract(p)",
        "get_os().remove(p)",
        "modules[0].copy(p)",
        "x.send_file(p)",
        "x.send_from_directory(p)",
    ],
)
def test_path_building_and_unlisted_calls_have_no_site(expression: str) -> None:
    assert locate_call_sites("a.py", expression, locator=PATH_LOCATOR_VERSION) == []


@pytest.mark.parametrize(
    ("imports", "expression", "callee"),
    [
        ("import os as _os", "_os.remove(p)", "_os.remove"),
        ("from os import remove", "remove(p)", "remove"),
        ("from shutil import copyfile as cp", "cp(a, b)", "cp"),
        ("from flask import send_file as sf", "sf(p)", "sf"),
        ("from custom import send_file as sf", "sf(p)", "sf"),
        ("from custom import send_from_directory as sfd", "sfd(p)", "sfd"),
        ("import os.path", "os.path.exists(p)", "os.path.exists"),
        ("import os.path as paths", "paths.isfile(p)", "paths.isfile"),
        ("from os import path as paths", "paths.exists(p)", "paths.exists"),
        ("import other as x\nimport os as x", "x.remove(p)", "x.remove"),
        ("def f():\n    from os import remove as rm", "rm(p)", "rm"),
    ],
)
def test_path_import_aliases(imports: str, expression: str, callee: str) -> None:
    line = len(imports.splitlines()) + 1
    assert locate_call_sites(
        "a.py", f"{imports}\n{expression}\n", locator=PATH_LOCATOR_VERSION
    ) == [{"path": "a.py", "span": _span(line, 1, line, len(expression) + 1), "callee": callee}]


@pytest.mark.parametrize(
    "source",
    [
        "import os as x\nimport other as x\nx.remove(p)",
        "from os import remove as rm\nfrom other import remove as rm\nrm(p)",
        "from other import open\nopen(p)",
        "import other.module\nother.remove(p)",
    ],
)
def test_only_the_final_import_binding_is_used(source: str) -> None:
    assert locate_call_sites("a.py", source, locator=PATH_LOCATOR_VERSION) == []


@pytest.mark.parametrize(
    "callee",
    [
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
        "flask.Response",
        "jinja2.Environment",
        "responses[0].Response",
        "get_module().Markup",
        "get_module().nested.Response",
    ],
)
def test_html_calls_have_their_source_callee_and_full_span(callee: str) -> None:
    expression = f"{callee}(x)"
    assert locate_call_sites("a.py", f"result = {expression}\n", locator=HTML_LOCATOR_VERSION) == [
        {"path": "a.py", "span": _span(1, 10, 1, 10 + len(expression)), "callee": callee}
    ]


@pytest.mark.parametrize(
    ("imports", "expression", "callee"),
    [
        ("from markupsafe import Markup as SafeMarkup", "SafeMarkup(x)", "SafeMarkup"),
        ("import flask as f", "f.Response(x)", "f.Response"),
        ("import jinja2 as j", "j.Environment(x)", "j.Environment"),
    ],
)
def test_html_import_aliases(imports: str, expression: str, callee: str) -> None:
    assert locate_call_sites(
        "a.py", f"{imports}\n{expression}\n", locator=HTML_LOCATOR_VERSION
    ) == [{"path": "a.py", "span": _span(2, 1, 2, len(expression) + 1), "callee": callee}]


@pytest.mark.parametrize(
    "expression",
    [
        "jsonify(x)",
        "'{}'.format(x)",
        "','.join(x)",
        "response.write(x)",
        "render_template(x)",
        "format_html_join(x)",
        "handlers[0](x)",
        "factory()(x)",
    ],
)
def test_unlisted_html_calls_have_no_site(expression: str) -> None:
    assert locate_call_sites("a.py", expression, locator=HTML_LOCATOR_VERSION) == []


@pytest.mark.parametrize(
    ("locator", "source", "region_text", "callee"),
    [
        (
            PATH_LOCATOR_VERSION,
            "open(os.path.join(BASE, name))",
            "os.path.join(BASE, name)",
            "open",
        ),
        (PATH_LOCATOR_VERSION, 'FileResponse(open(p, "rb"))', 'open(p, "rb")', "open"),
        (HTML_LOCATOR_VERSION, "HttpResponse(mark_safe(x))", "mark_safe(x)", "mark_safe"),
        (PATH_LOCATOR_VERSION, "open(open(p))", "open(p)", "open"),
    ],
)
def test_reported_regions_select_the_innermost_located_call(
    locator: str, source: str, region_text: str, callee: str
) -> None:
    sites = locate_call_sites("a.py", source, locator=locator)
    start = source.index(region_text) + 1
    site = site_of(_span(1, start, 1, start + len(region_text)), "a.py", sites)
    assert site is not None and site["callee"] == callee
    expected_start = 1 if region_text.startswith("os.path.join") else start
    assert site["span"]["startColumn"] == expected_start


@pytest.mark.parametrize(
    ("locator", "callee"), [(PATH_LOCATOR_VERSION, "open"), (HTML_LOCATOR_VERSION, "Response")]
)
@pytest.mark.parametrize("source", ["{callee}('é')", "{callee}(x)  # é", "{callee}(\n    'é'\n)"])
def test_calls_touching_non_ascii_lines_have_no_site(
    locator: str, callee: str, source: str
) -> None:
    assert locate_call_sites("a.py", source.format(callee=callee), locator=locator) == []


@pytest.mark.parametrize(
    ("locator", "callee"), [(PATH_LOCATOR_VERSION, "open"), (HTML_LOCATOR_VERSION, "Response")]
)
def test_nested_and_multiline_sites_are_all_returned_in_source_order(
    locator: str, callee: str
) -> None:
    source = f"{callee}({callee}(x)); {callee}(y)\n{callee}(\n    z\n)\n"
    width = len(callee)
    assert locate_call_sites("a.py", source, locator=locator) == [
        {"path": "a.py", "span": _span(1, 1, 1, 2 * width + 6), "callee": callee},
        {"path": "a.py", "span": _span(1, width + 2, 1, 2 * width + 5), "callee": callee},
        {"path": "a.py", "span": _span(1, 2 * width + 8, 1, 3 * width + 11), "callee": callee},
        {"path": "a.py", "span": _span(2, 1, 4, 2), "callee": callee},
    ]


@pytest.mark.parametrize(
    ("locator", "callee"), [(PATH_LOCATOR_VERSION, "open"), (HTML_LOCATOR_VERSION, "Response")]
)
def test_unparsed_files_are_reported_and_files_are_sorted(locator: str, callee: str) -> None:
    with pytest.raises(SyntaxError):
        locate_call_sites("broken.py", "def broken(", locator=locator)
    sites, unparsed = locate_all(
        {
            "z.py": f"{callee}(z)",
            "bad-z.py": "def broken(",
            "a.py": f"{callee}(a)",
            "bad-a.py": "print 'x'",
            "null.py": "\0",
        },
        locator=locator,
    )
    assert sites == [
        {"path": path, "span": _span(1, 1, 1, len(callee) + 4), "callee": callee}
        for path in ["a.py", "z.py"]
    ]
    assert unparsed == ["bad-a.py", "bad-z.py", "null.py"]
    assert locate_all({}, locator=locator) == ([], [])


def test_unknown_locators_raise_even_without_sources() -> None:
    with pytest.raises(ValueError, match="Unknown call-site locator"):
        locate_call_sites("a.py", "open(p)", locator="unknown")
    with pytest.raises(ValueError, match="Unknown call-site locator"):
        locate_all({}, locator="unknown")
    with pytest.raises(ValueError, match="Unknown call-site locator"):
        locate_all({"a.py": "open(p)"}, locator="unknown")


def test_an_imported_alias_of_the_builtin_open_is_a_path_site() -> None:
    source = "from builtins import open as fopen\nimport builtins\nfopen(p)\nbuiltins.open(q)\n"
    sites = locate_call_sites("app.py", source, locator=PATH_LOCATOR_VERSION)
    assert [site["callee"] for site in sites] == ["fopen", "builtins.open"]
