"""JavaScript sink reader v2 (`javascript-sinks-v2`, CF-10) against reader v1, call by call.

CF-10: a located call whose argument list holds a comment, a string or a regular expression with a
bracket (the reviewer's `cp.exec(req.query.cmd /* ) */, done)`) is left out by reader v1, so the
run becomes partial and the call's alerts fall apart. Reader v2 must split such calls correctly,
keep every call v1 splits exactly as v1 reads it, and keep a call it cannot split with certainty
located with `arguments_unknown`. Reader v1 itself must not change: the old profiles read stored
output with it. The inputs are synthetic.
"""

import json
from typing import Any

import pytest

from app.scanners.profile import JAVASCRIPT_LOCATORS
from app.triage.sinks_javascript import read_javascript_sink_output
from app.triage.sinks_javascript_v2 import JAVASCRIPT_LOCATOR_V2, read_javascript_sink_output_v2

RULE = "rules.sink-locator-v2-child-process-namespace"
LINE = 3


def _point(source: str, offset: int) -> dict[str, int]:
    before = source[:offset]
    return {
        "line": before.count("\n") + 1,
        "col": len(before.rsplit("\n", 1)[-1]) + 1,
        "offset": offset,
    }


def _source(call: str) -> str:
    return f"const cp = require('child_process');\nfunction f(req, s, done) {{\n  {call};\n}}\n"


def _read(call: str, reader: Any = read_javascript_sink_output_v2) -> Any:
    source = _source(call)
    start = source.index(call)
    payload = json.dumps(
        {
            "results": [
                {
                    "check_id": RULE,
                    "path": "index.js",
                    "start": _point(source, start),
                    "end": _point(source, start + len(call)),
                }
            ]
        }
    )
    return reader(payload, {"index.js": source})


def _full_span(call: str) -> dict[str, int]:
    source = _source(call)
    start, end = _point(source, source.index(call)), _point(source, source.index(call) + len(call))
    return {
        "startLine": start["line"],
        "startColumn": start["col"],
        "endLine": end["line"],
        "endColumn": end["col"],
    }


def _args(sink: Any) -> list[tuple[Any, str, str]]:
    return [(a["position"], a["text"], a["value_kind"]) for a in sink["args"]]


def test_the_profile_loader_and_the_reader_name_the_same_version():
    assert JAVASCRIPT_LOCATORS == frozenset({JAVASCRIPT_LOCATOR_V2})


# Calls reader v1 leaves out (or, where marked, keeps without arguments), with the arguments v2
# must find. The first three are the reviewer's inputs verbatim (Codex checks 5, 6 and 8); the
# comment stays part of the argument's text.
V1_KEEPS_WITHOUT_ARGUMENTS = {'cp.exec(s.split(/[,(]/).join(" "), (e) => done(e, /)/.test(e)),)'}
SPLIT_BY_V2 = {
    "cp.exec(req.query.cmd /* ) */, done)": [
        (0, "req.query.cmd /* ) */", "expression"),
        (1, "done", "name"),
    ],
    "cp.exec(req.query.cmd /* ( */, done)": [
        (0, "req.query.cmd /* ( */", "expression"),
        (1, "done", "name"),
    ],
    # A `)` inside a string inside a comment.
    "cp.exec(req.query.cmd /* \") ' */, done)": [
        (0, "req.query.cmd /* \") ' */", "expression"),
        (1, "done", "name"),
    ],
    # A regular-expression literal holding `)`.
    'cp.exec(req.query.cmd.replace(/[)]/g, ""), done)': [
        (0, 'req.query.cmd.replace(/[)]/g, "")', "expression"),
        (1, "done", "name"),
    ],
    # A template literal holding `)` inside a nested template of a substitution.
    "cp.exec(`a ${`b)`} c`, done)": [(0, "`a ${`b)`} c`", "string"), (1, "done", "name")],
    # Line comments holding `)`.
    'cp.exec("ls", // )\n    cb)': [(0, '"ls"', "string"), (1, "// )\n    cb", "expression")],
    "cp.exec(req.query.cmd // )\n    , done)": [
        (0, "req.query.cmd // )", "expression"),
        (1, "done", "name"),
    ],
    # A nested call holding the comment.
    "cp.exec(build(req.query.cmd /* ) */), done)": [
        (0, "build(req.query.cmd /* ) */)", "expression"),
        (1, "done", "name"),
    ],
    # The transpiled callee (Codex check 6, item 2).
    "(0, cp.exec)(req.query.cmd /* ) */, done)": [
        (0, "req.query.cmd /* ) */", "expression"),
        (1, "done", "name"),
    ],
    # A comment in an array argument: still one array literal.
    'cp.execFile("ls", ["-l" /* ] */, req.query.dir])': [
        (0, '"ls"', "string"),
        (1, '["-l" /* ] */, req.query.dir]', "list"),
    ],
    # Nested template literals, with a string and a comment holding `)` in the substitutions.
    'cp.exec(`a ${ "b)" + `c ${ d /* ) */ }` } e`, done)': [
        (0, '`a ${ "b)" + `c ${ d /* ) */ }` } e`', "string"),
        (1, "done", "name"),
    ],
    # A `/` and a `)` in a regular expression's character class.
    'cp.exec(s.replace(/[/)]/g, ""), done)': [
        (0, 's.replace(/[/)]/g, "")', "expression"),
        (1, "done", "name"),
    ],
    # `//` inside a string, then a comment holding `)`.
    'cp.exec("http://a/b)" /* ) */, done)': [
        (0, '"http://a/b)" /* ) */', "string"),
        (1, "done", "name"),
    ],
    # A regular expression after `return`, and a comment holding `}` after an object.
    "cp.exec(cmd, function () { return /)/.test(x) })": [
        (0, "cmd", "name"),
        (1, "function () { return /)/.test(x) }", "expression"),
    ],
    "cp.exec(cmd, { cwd: dir } /* } */)": [(0, "cmd", "name"), (1, "{ cwd: dir } /* } */", "dict")],
    # A process call: its options are read, so the argument roles are known again.
    'cp.spawn("sh", ["-c", req.query.cmd /* ) */], { shell: false })': [
        (0, '"sh"', "string"),
        (1, '["-c", req.query.cmd /* ) */]', "list"),
        (2, "{ shell: false }", "dict"),
    ],
    # A regular expression after `,` and after `(`, both certain, and a trailing comma.
    'cp.exec(s.split(/[,(]/).join(" "), (e) => done(e, /)/.test(e)),)': [
        (0, 's.split(/[,(]/).join(" ")', "expression"),
        (1, "(e) => done(e, /)/.test(e))", "expression"),
    ],
}


@pytest.mark.parametrize("call", sorted(SPLIT_BY_V2))
def test_v1_leaves_the_call_out_and_v2_splits_it(call):
    sinks, unreadable = _read(call, read_javascript_sink_output)
    if call in V1_KEEPS_WITHOUT_ARGUMENTS:
        assert unreadable == [] and sinks[0]["args"] == [] and sinks[0]["arguments_unknown"]
    else:
        assert sinks == [] and unreadable == [("index.js", LINE)], "v1 must stay as it was"

    sinks, unreadable = _read(call)
    assert unreadable == [] and len(sinks) == 1
    (sink,) = sinks
    assert "arguments_unknown" not in sink
    assert sink["span"] == _full_span(call)
    assert sink["sink_kind"] in {
        "child_process.exec",
        "child_process.execFile",
        "child_process.spawn",
    }
    assert _args(sink) == SPLIT_BY_V2[call]


def test_the_argument_spans_of_a_split_call_cover_the_alert_regions():
    call = "cp.exec(req.query.cmd /* ) */, done)"
    (sink,), _ = _read(call)
    first, second = sink["args"]
    column = len("  cp.exec(") + 1
    assert first["span"] == {
        "startLine": LINE,
        "startColumn": column,
        "endLine": LINE,
        "endColumn": column + len("req.query.cmd /* ) */"),
    }
    assert second["span"]["startColumn"] == column + len("req.query.cmd /* ) */, ")
    assert sink["callee"] == "cp.exec"


# Calls v1 splits: v2 must give exactly v1's records (callee, arguments, kinds, spans).
READ_BY_V1 = [
    'cp.exec("ls -l")',
    'cp.exec("ls " + req.query.dir, (e, out) => done(out))',
    'cp.execFile("ls", ["-l", "-a"])',
    'cp.execFile("ls", ["-l", req.query.dir], opts)',
    'cp.exec("curl http://example.com/a//b")',
    "cp.exec(`ls ${dir} // not a comment`)",
    'cp.exec("ls " + (s / 2) + "/ x")',
    'cp.exec((a) / 2 + "/* ) */", done)',
    'cp.exec("ls", (e, out) => done(out.split("/")))',
    "cp.exec(`ls )` + req.query.dir, done)",
    "cp.exec(`x ${a /* ) */}`, done)",
    'cp.exec("echo ok", /* callback */ () => other.execFile("sh", ["-c", req.query.x]))',
    "require('child_process').exec(req.query.cmd)",
    "(0, cp.exec)(req.query.cmd, done)",
]


@pytest.mark.parametrize("call", READ_BY_V1)
def test_a_call_v1_splits_is_read_exactly_as_v1_reads_it(call):
    old = _read(call, read_javascript_sink_output)
    assert old[1] == [] and old[0] and "arguments_unknown" not in old[0][0]
    assert _read(call) == old


# Calls whose split is not certain: v2 keeps them located, with their span and no arguments.
UNCERTAIN = {
    # `/` after `)`: a regular expression (an `if` head) or a division; the two readings differ.
    "cp.exec(a, function () { if (x) /[(]/.test(y); })": "cp.exec",
    "cp.exec(a, function () { if (x) /,/.test(y); })": "cp.exec",
    # An unterminated comment inside the argument list.
    "cp.exec(a /* ), done)": "cp.exec",
    # An array argument that is not one array literal (v1's S6b rule, kept).
    'cp.execFile("ls", ["-l"].concat(req.query.args))': "cp.execFile",
    # JSX text in an argument.
    "cp.exec(cmd, () => render(<p>it's (done</p>))": "cp.exec",
    # `/` after `)`, `}` or `++`, where the other reading moves a bracket: v2 does not choose,
    # even where the division reading is the real one (the first two).
    "cp.exec((a) / 2 + /)/.source, done)": "cp.exec",
    "cp.exec(x++ / 2 /* ) */, done)": "cp.exec",
    "cp.exec(cmd, () => { if (a) { b() } /x)/.test(y) })": "cp.exec",
}


@pytest.mark.parametrize("call", sorted(UNCERTAIN))
def test_a_call_that_cannot_be_split_with_certainty_stays_located_without_arguments(call):
    sinks, unreadable = _read(call)
    assert unreadable == [] and len(sinks) == 1
    (sink,) = sinks
    assert sink["args"] == [] and sink["arguments_unknown"] is True
    assert sink["span"] == _full_span(call)
    assert sink["callee"] == UNCERTAIN[call]


def test_v1_keeps_its_own_reading_of_the_uncertain_calls():
    """Recorded before CF-10: which of these v1 leaves out and which it keeps without arguments."""
    left_out, unknown = [], []
    for call in sorted(UNCERTAIN):
        sinks, unreadable = _read(call, read_javascript_sink_output)
        if unreadable:
            left_out.append(call)
        else:
            assert sinks[0].get("arguments_unknown") is True
            unknown.append(call)
    assert left_out == sorted(
        [
            "cp.exec(a /* ), done)",
            "cp.exec(a, function () { if (x) /[(]/.test(y); })",
            "cp.exec(cmd, () => render(<p>it's (done</p>))",
            "cp.exec((a) / 2 + /)/.source, done)",
            "cp.exec(x++ / 2 /* ) */, done)",
            "cp.exec(cmd, () => { if (a) { b() } /x)/.test(y) })",
        ]
    )
    assert unknown == sorted(
        [
            "cp.exec(a, function () { if (x) /,/.test(y); })",
            'cp.execFile("ls", ["-l"].concat(req.query.args))',
        ]
    )


def test_the_reviewers_callback_input_gets_its_arguments_from_v2_and_none_from_v1():
    """S6b's input: v1 keeps it without arguments; v2 splits it at the real comma."""
    call = 'cp.exec(/* ( */ "echo ok", () => other.execFile("sh", ["-c", req.query.cmd]) /* ) */)'
    (old,), _ = _read(call, read_javascript_sink_output)
    assert old["args"] == [] and old["arguments_unknown"] is True
    (new,), _ = _read(call)
    assert _args(new) == [
        (0, '/* ( */ "echo ok"', "expression"),
        (1, '() => other.execFile("sh", ["-c", req.query.cmd]) /* ) */', "expression"),
    ]
    assert new["span"] == old["span"] and new["callee"] == old["callee"]


def test_a_located_text_that_is_not_a_call_is_still_left_out():
    for text in ("cp.exec", "cp.exec(a) + 1"):
        sinks, unreadable = _read(text)
        assert sinks == [] and unreadable == [("index.js", LINE)], text


def test_malformed_locator_output_still_raises():
    with pytest.raises(ValueError, match="sink-locator rule"):
        read_javascript_sink_output_v2(
            json.dumps({"results": [{"check_id": "other", "path": "index.js"}]}),
            {"index.js": ""},
        )
    with pytest.raises(ValueError, match="must contain results"):
        read_javascript_sink_output_v2("{}", {})
