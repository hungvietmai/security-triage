"""Synthetic boundary cases for P22/P79; no research fixtures or source execution."""

from __future__ import annotations

import ast
from typing import Any

import pytest

from app.triage.value_proof import FAMILIES, VALUE_PROOF_VERSION, value_origin_proof


def _site(source: str, callee: str) -> dict[str, Any]:
    tree = ast.parse(source)
    written = ast.unparse(ast.parse(callee, mode="eval").body)
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and ast.unparse(node.func) == written
    ]
    (call,) = calls
    assert call.end_lineno is not None
    assert call.end_col_offset is not None
    return {
        "path": "synthetic.py",
        "callee": callee,
        "span": {
            "startLine": call.lineno,
            "startColumn": call.col_offset + 1,
            "endLine": call.end_lineno,
            "endColumn": call.end_col_offset + 1,
        },
    }


def _proof(source: str, family: str, callee: str) -> tuple[dict[str, Any] | None, str]:
    return value_origin_proof(_site(source, callee), source, family=family)


@pytest.mark.parametrize(
    ("family", "callee"),
    [("path-traversal", "open"), ("cross-site-scripting", "make_response")],
)
@pytest.mark.parametrize(
    ("prefix", "expression", "forms", "names"),
    [
        ("", '"fixed"', [], {}),
        ("", '"fixed" + "/file"', ["+"], {}),
        ("", '"%s/file" % "fixed"', ["%"], {}),
        ("", 'f"fixed/{7}"', ["f-string"], {}),
        ("", '"{}/file".format("fixed")', [".format"], {}),
        ("", '"/".join(["fixed", "file"])', [".join"], {}),
        ("", '"fixed" if flag else "other"', ["conditional"], {}),
        ("", '["fixed", "file"]', [], {}),
        ("", '("fixed", "file")', [], {}),
        ('NAME = "fixed"\n', "NAME", [], {"NAME": 1}),
        ('def f():\n    name = "fixed"\n    ', "name", [], {"name": 2}),
        ('NAME = "fixed"\ndef f():\n    ', "NAME", [], {"NAME": 1}),
        ("import sys\n", "sys.executable", ["sys.executable"], {}),
        ("import shlex\n", 'shlex.split("fixed file")', ["shlex.split"], {}),
    ],
)
def test_const_origin_forms_are_shared(
    family: str,
    callee: str,
    prefix: str,
    expression: str,
    forms: list[str],
    names: dict[str, int],
) -> None:
    source = f"{prefix}{callee}({expression})\n"
    site = _site(source, callee)
    proof, reason = value_origin_proof(site, source, family=family)
    assert reason == ""
    assert proof == {
        "id": VALUE_PROOF_VERSION,
        "family": family,
        "call_kind": callee,
        "span": site["span"],
        "arguments": 1,
        "forms": forms,
        "names": names,
        "literal_at_the_call": not names and not forms,
    }
    assert value_origin_proof(site, source, family=family, tree=ast.parse(source)) == (
        proof,
        reason,
    )


@pytest.mark.parametrize(
    ("family", "callee", "keyword"),
    [
        *(
            ("path-traversal", "open", key)
            for key in ("file", "path", "filename", "name", "src", "dst")
        ),
        *(
            ("cross-site-scripting", "Response", key)
            for key in ("content", "body", "html", "source", "response")
        ),
    ],
)
def test_each_named_value_is_selected(family: str, callee: str, keyword: str) -> None:
    proof, reason = _proof(f'{callee}({keyword}="fixed")', family, callee)
    assert reason == ""
    assert proof is not None
    assert proof["arguments"] == 1
    proof, reason = _proof(f"def f(user):\n    {callee}({keyword}=user)", family, callee)
    assert proof is None
    assert reason == "parameter"


@pytest.mark.parametrize("callee", ["shutil.copy", "shutil.copyfile", "shutil.move", "os.rename"])
@pytest.mark.parametrize("arguments", ['"a", "b"', 'src="a", dst="b"', '"a", dst="b"'])
def test_both_paths_are_proven(callee: str, arguments: str) -> None:
    proof, reason = _proof(f"{callee}({arguments})", "path-traversal", callee)
    assert reason == ""
    assert proof is not None
    assert proof["arguments"] == 2
    assert proof["call_kind"] == callee


@pytest.mark.parametrize("callee", ["shutil.copy", "shutil.copyfile", "shutil.move", "os.rename"])
@pytest.mark.parametrize(
    ("arguments", "reason"),
    [
        ('user, "b"', "parameter"),
        ('"a", user', "parameter"),
        ('src=user, dst="b"', "parameter"),
        ('src="a", dst=user', "parameter"),
        ('"a"', "argument_not_found"),
        ('dst="b"', "argument_not_found"),
        ('src="a"', "argument_not_found"),
        ("*user", "argument_not_found"),
    ],
)
def test_either_missing_or_dynamic_path_prevents_proof(
    callee: str, arguments: str, reason: str
) -> None:
    assert _proof(f"def f(user):\n    {callee}({arguments})", "path-traversal", callee) == (
        None,
        reason,
    )


@pytest.mark.parametrize(
    "method", ["open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink", "mkdir"]
)
@pytest.mark.parametrize(
    ("prefix", "receiver"),
    [
        ("", 'Path("fixed", "file")'),
        ("import pathlib\n", 'pathlib.Path("fixed", "file")'),
        ("", 'PurePath("fixed", "file")'),
        ("from pathlib import Path as P\n", 'P("fixed", "file")'),
        ("import pathlib as pl\n", 'pl.PurePath("fixed", "file")'),
    ],
)
def test_path_methods_prove_constructor_arguments(method: str, prefix: str, receiver: str) -> None:
    # write_text/write_bytes take data, not another path: the data is outside P22's claim.
    callee = f"{receiver}.{method}"
    proof, reason = _proof(f"{prefix}{callee}(data)", "path-traversal", callee)
    assert reason == ""
    assert proof is not None
    assert proof["arguments"] == 2


@pytest.mark.parametrize(
    "method", ["open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink", "mkdir"]
)
@pytest.mark.parametrize(
    ("receiver", "reason"),
    [
        ("path", "argument_not_found"),
        ("get_path()", "argument_not_found"),
        ('other.Path("fixed")', "argument_not_found"),
        ("Path()", "argument_not_found"),
        ("Path(*paths)", "argument_not_found"),
        ("Path(**options)", "argument_not_found"),
        ("Path(user)", "parameter"),
        ('Path("fixed", user)', "parameter"),
        ('pathlib.Path("fixed", user)', "parameter"),
        ("PurePath(user)", "parameter"),
    ],
)
def test_path_methods_require_constant_constructor_arguments(
    method: str, receiver: str, reason: str
) -> None:
    callee = f"{receiver}.{method}"
    assert _proof(f"def f(user):\n    {callee}('fixed')", "path-traversal", callee) == (
        None,
        reason,
    )


@pytest.mark.parametrize(
    ("source", "family", "callee", "kind", "arguments"),
    [
        (
            'from flask import make_response as mr\nmr("fixed")',
            "cross-site-scripting",
            "mr",
            "flask.make_response",
            1,
        ),
        (
            'import shutil as sh\nsh.copy("a", "b")',
            "path-traversal",
            "sh.copy",
            "shutil.copy",
            2,
        ),
        (
            'from os import rename as mv\nmv(src="a", dst="b")',
            "path-traversal",
            "mv",
            "os.rename",
            2,
        ),
        ('import io as i\ni.open("a")', "path-traversal", "i.open", "io.open", 1),
        (
            'import os.path\nos.path.exists("a")',
            "path-traversal",
            "os.path.exists",
            "os.path.exists",
            1,
        ),
    ],
)
def test_import_aliases_decide_the_call_kind(
    source: str, family: str, callee: str, kind: str, arguments: int
) -> None:
    proof, reason = _proof(source, family, callee)
    assert reason == ""
    assert proof is not None
    assert proof["call_kind"] == kind
    assert proof["arguments"] == arguments


@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize(
    ("prefix", "expression", "reason"),
    [
        ("import os\n", 'os.path.join("fixed", "file")', "call"),
        ("def f(user):\n    ", "user", "parameter"),
        ('NAME = "a"\nNAME = "b"\n', "NAME", "name_not_bound_exactly_once"),
        (
            'def f():\n    name = "a"\n    name = "b"\n    ',
            "name",
            "name_not_bound_exactly_once",
        ),
        ("", "obj.path", "attribute"),
        ("", 'paths["file"]', "unsupported_expression"),
        ("", 'request.args["file"]', "unsupported_expression"),
        ("", "get_value()", "call"),
        ("", "[x for x in values]", "unsupported_expression"),
        ("", "unknown", "name_without_a_binding"),
        (
            'def f():\n    name = "a"\n    name += "b"\n    ',
            "name",
            "name_not_bound_exactly_once",
        ),
        (
            "def f(names):\n    for name in names:\n        ",
            "name",
            "name_not_bound_exactly_once",
        ),
        (
            'NAME = "a"\ndef f():\n    global NAME\n    ',
            "NAME",
            "name_declared_global_or_nonlocal",
        ),
        ("def f(sys):\n    ", "sys.executable", "attribute"),
    ],
)
def test_nonconstant_values_keep_the_provers_reason(
    family: str, prefix: str, expression: str, reason: str
) -> None:
    callee = "open" if family == "path-traversal" else "Response"
    assert _proof(f"{prefix}{callee}({expression})", family, callee) == (None, reason)


@pytest.mark.parametrize(
    ("source", "family", "callee", "reason"),
    [
        (
            'archive.extractall("fixed")',
            "path-traversal",
            "archive.extractall",
            "call_not_covered",
        ),
        (
            'Path("fixed").extractall()',
            "path-traversal",
            'Path("fixed").extractall',
            "call_not_covered",
        ),
        ('Template("fixed")', "cross-site-scripting", "Template", "call_not_covered"),
        ('Environment("fixed")', "cross-site-scripting", "Environment", "call_not_covered"),
        ('other.Template("fixed")', "cross-site-scripting", "other.Template", "call_not_covered"),
        (
            'from jinja2 import Environment as E\nE("fixed")',
            "cross-site-scripting",
            "E",
            "call_not_covered",
        ),
        (
            'from mako.template import Template as T\nT("fixed")',
            "cross-site-scripting",
            "T",
            "call_not_covered",
        ),
        ("open()", "path-traversal", "open", "argument_not_found"),
        ("Response()", "cross-site-scripting", "Response", "argument_not_found"),
        ('open(mode="r")', "path-traversal", "open", "argument_not_found"),
        ("Response(status=200)", "cross-site-scripting", "Response", "argument_not_found"),
        ("open(*paths)", "path-traversal", "open", "argument_not_found"),
        ("Response(**options)", "cross-site-scripting", "Response", "argument_not_found"),
        ('unknown("fixed")', "path-traversal", "unknown", "call_not_covered"),
        ('open("fixed")', "cross-site-scripting", "open", "call_not_covered"),
        ('Response("fixed")', "path-traversal", "Response", "call_not_covered"),
        ('open("fixed")', "unsupported-family", "open", "call_not_covered"),
    ],
)
def test_uncovered_calls_and_missing_arguments(
    source: str, family: str, callee: str, reason: str
) -> None:
    assert _proof(source, family, callee) == (None, reason)


@pytest.mark.parametrize("family", FAMILIES)
def test_unlocated_calls_and_unparsable_source(family: str) -> None:
    source = 'open("fixed")\n'
    site = _site(source, "open")
    assert value_origin_proof(site, None, family=family) == (None, "call_not_located")
    assert value_origin_proof(site, "def broken(:", family=family) == (
        None,
        "source_unparsable",
    )
    assert value_origin_proof(site, "name = 1", family=family) == (None, "call_not_located")
    for span in (None, {}, {"startLine": "1"}, {**site["span"], "startColumn": 0}):
        assert value_origin_proof({**site, "span": span}, source, family=family) == (
            None,
            "call_not_located",
        )
