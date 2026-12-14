"""JavaScript sink reader v2 (`javascript-sinks-v2`, CF-10) against reader v1, call by call.

CF-10: a located call whose argument list holds a comment, a string or a regular expression with a
bracket (the reviewer's `cp.exec(req.query.cmd /* ) */, done)`) is left out by reader v1, so the
run becomes partial and the call's alerts fall apart. Reader v2 must split such calls correctly,
keep every call v1 splits at its own lexer's boundaries exactly as v1 reads it, and keep a call it
cannot split with certainty located with `arguments_unknown`. Reader v1 itself must not change:
the old profiles read stored output with it. The inputs are synthetic.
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
        # Semgrep's offsets count bytes (the readers slice UTF-8); equal to `offset` for ASCII.
        "offset": len(before.encode("utf-8")),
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


# Calls v1 splits where v2's lexer reads the same boundaries: v2 must give exactly v1's records
# (callee, arguments, kinds, spans). Since the differential check of 15/12, the lexer must agree
# (directly, or in its reading that knows which `)` ends a call or a statement head); `COST`
# below lists calls v1 splits correctly that v2 no longer splits.
READ_BY_V1 = [
    'cp.exec("ls -l")',
    'cp.exec("ls " + req.query.dir, (e, out) => done(out))',
    'cp.execFile("ls", ["-l", "-a"])',
    'cp.execFile("ls", ["-l", req.query.dir], opts)',
    'cp.exec("curl http://example.com/a//b")',
    "cp.exec(`ls ${dir} // not a comment`)",
    'cp.exec("ls " + (s / 2) + "/ x")',
    # `/` after a `)`: the lexer forks; its second reading settles a parenthesized expression's
    # and a call's `)` as a division (the last one is the shape of an H5-JS call, cf10 doc 13).
    'cp.exec((a) / 2 + "/* ) */", done)',
    'cp.exec("ls " + a.join(","), function (e) { cb(parseInt(d[3])/30, parseInt(d[2])/30); })',
    'cp.exec("ls", (e, out) => done(out.split("/")))',
    "cp.exec(`ls )` + req.query.dir, done)",
    "cp.exec(`x ${a /* ) */}`, done)",
    'cp.exec("echo ok", /* callback */ () => other.execFile("sh", ["-c", req.query.x]))',
    "require('child_process').exec(req.query.cmd)",
    "(0, cp.exec)(req.query.cmd, done)",
    # `<` after a `)`: a comparison here (JSX could follow an `if (...)`).
    "cp.exec(f(x) < 0, c)",
    "cp.exec(f(x) < y, c)",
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


# ----------------------------------------------------------------------------- review (15/12)
# An independent review found readings of v2 that split a call where a JavaScript parser sees a
# different argument list. The worst kind leaves one string literal as the only argument, which
# the literal proof (`evidence._literal_proof`) turns into P4 on the reference list although the
# real argument is `req.query.cmd`. Every input below is synthetic and minimal.

# Annex B: in a script, `<!--` anywhere and `-->` at the start of a line begin a line comment.
# The readers took them for operators, so the `)` hidden in the comment closed the real argument
# list and `("ls"` (also hidden) became the "argument list". v2 now keeps every call whose text
# holds `<!--`, or `-->` after a line break, located without arguments, even where v1 splits it.
HTML_LIKE_COMMENTS = [
    # v1 splits this one; v2 used to return v1's reading.
    'cp.exec(req.query.cmd <!-- ).exec("ls"\n  )',
    # v1 leaves this one out; v2's lexer used to split it the same wrong way.
    'cp.exec(req.query.cmd /* ) */ <!-- ).exec("ls"\n  )',
    # `-->` at the start of a line, and after a block comment that holds the line break.
    'cp.exec(req.query.cmd\n  --> ).exec("ls"\n  )',
    'cp.exec(req.query.cmd /*\n  */ --> ).exec("ls"\n  )',
]


@pytest.mark.parametrize("call", HTML_LIKE_COMMENTS)
def test_an_html_like_comment_keeps_the_call_located_without_arguments(call):
    sinks, unreadable = _read(call)
    assert unreadable == [] and len(sinks) == 1
    (sink,) = sinks
    assert sink["args"] == [] and sink["arguments_unknown"] is True
    assert sink["span"] == _full_span(call)
    assert sink["callee"] == "cp.exec" and sink["sink_kind"] == "child_process.exec"


def test_v1_keeps_its_reading_of_html_like_comments_for_the_old_profiles():
    """The same defect is in v1 and stays there: every profile without the reader key (including
    `minimal-v0.2`) must read stored output exactly as before. Recorded, not endorsed."""
    for call in HTML_LIKE_COMMENTS:
        sinks, unreadable = _read(call, read_javascript_sink_output)
        if call == HTML_LIKE_COMMENTS[1]:
            assert sinks == [] and unreadable == [("index.js", LINE)]
            continue
        (sink,) = sinks
        assert sink["callee"].endswith(").exec") and _args(sink) == [(0, '"ls"', "string")]


# A split is used only when the text before its argument list is a callee shape the locator
# reports (`cp.exec`, `exec`, `cp?.exec`, `(0, cp.exec)`, `require('child_process').exec`, with
# an optional call's `?.`), whichever reading found it. v1 takes a quote inside a template's
# `${}` for the end of the template, so below it pairs the final `)` with `("ls"` in the line
# comment; v2 now reads such a call with its lexer.
def test_a_split_whose_callee_is_not_a_locator_shape_is_not_used():
    call = "cp.exec(`${req.query.cmd + '`'}` // ').exec(\"ls\"\n  )"
    (old,), _ = _read(call, read_javascript_sink_output)
    assert old["callee"].endswith(").exec") and _args(old) == [(0, '"ls"', "string")]
    (sink,), unreadable = _read(call)
    assert unreadable == [] and "arguments_unknown" not in sink
    assert sink["callee"] == "cp.exec" and sink["span"] == _full_span(call)
    assert _args(sink) == [(0, "`${req.query.cmd + '`'}` // ').exec(\"ls\"", "string")]


@pytest.mark.parametrize(
    "call",
    [
        "cp.exec<string>(req.query.cmd /* ) */)",
        # The same with an HTML-like comment: no reading of v1 or a locator shape finds a callee.
        "cp.exec<string>(req.query.cmd /* ) */ <!-- x\n  )",
    ],
)
def test_a_callee_outside_the_locator_shapes_keeps_arguments_unknown(call):
    """A TypeScript type argument is not one of the locator's callee shapes: not split, even
    where the split would be right. The call stays located (v2 kept it before the review)."""
    (sink,), unreadable = _read(call)
    assert unreadable == [] and sink["args"] == [] and sink["arguments_unknown"] is True
    assert sink["span"] == _full_span(call) and sink["callee"] == "cp.exec<string>"


# An optional call keeps its sink kind, so the command argument keeps the shell-command role.
OPTIONAL_CALLS = {
    "cp.exec?.(req.query.cmd)": [(0, "req.query.cmd", "expression")],
    "cp.exec?.(req.query.cmd /* ) */, done)": [
        (0, "req.query.cmd /* ) */", "expression"),
        (1, "done", "name"),
    ],
}


@pytest.mark.parametrize("call", sorted(OPTIONAL_CALLS))
def test_an_optional_call_resolves_to_its_sink_kind(call):
    (sink,), unreadable = _read(call)
    assert unreadable == [] and "arguments_unknown" not in sink
    assert sink["callee"] == "cp.exec?." and sink["sink_kind"] == "child_process.exec"
    assert _args(sink) == OPTIONAL_CALLS[call]


# Readings the lexer used to settle and a JavaScript or TypeScript parser does not read that way.
# Each split the argument list definitely and wrongly; each is now uncertain. `/* ) */` makes v1
# leave the call out, so the lexer reads it.
LEXER_UNCERTAIN = [
    # A non-ASCII character in code: NBSP or a BOM is a space to JavaScript, so `typeof` ends there
    # and `/,/g` is a regular expression; the lexer read `typeof ` as one name.
    "cp.exec(req.query.cmd /* ) */, typeof /,/g, a / b)",
    "cp.exec(req.query.cmd /* ) */, typeof﻿/,/g, a / b)",
    # A keyword after which `/` starts a regular expression (here `extends` of a class expression).
    "cp.exec(req.query.cmd /* ) */, class extends /,/g {}, a / b)",
    # A keyword after spread is not a property name.
    "cp.exec(req.query.cmd /* ) */, ...await /,/g, a / b)",
    # TypeScript's non-null `!` and a closing type argument `>`: `/` may be a division.
    "cp.exec(req.query.cmd /* ) */, x! / 2, y / 3)",
    "cp.exec(req.query.cmd /* ) */, x as Array<string> / 2, y / 3)",
    # JSX: its text is not JavaScript (the comma, and `</p>` read as a regular expression).
    "cp.exec(req.query.cmd /* ) */, () => <p>x, y</p>, z / 2)",
]


@pytest.mark.parametrize("call", LEXER_UNCERTAIN)
def test_a_reading_the_lexer_cannot_settle_keeps_arguments_unknown(call):
    sinks, unreadable = _read(call, read_javascript_sink_output)
    assert sinks == [] and unreadable == [("index.js", LINE)], "v1 must stay as it was"
    (sink,), unreadable = _read(call)
    assert unreadable == [] and sink["args"] == [] and sink["arguments_unknown"] is True
    assert sink["callee"] == "cp.exec" and sink["span"] == _full_span(call)


# Non-ASCII text inside a string, a comment, a template or a regular expression is not code.
NON_ASCII_OUTSIDE_CODE = {
    'cp.exec("é" /* ) ü */, done)': [(0, '"é" /* ) ü */', "string"), (1, "done", "name")],
    "cp.exec(`ä ${b} )`, s.replace(/[ö)]/g, ''), done)": [
        (0, "`ä ${b} )`", "string"),
        (1, "s.replace(/[ö)]/g, '')", "expression"),
        (2, "done", "name"),
    ],
}


@pytest.mark.parametrize("call", sorted(NON_ASCII_OUTSIDE_CODE))
def test_non_ascii_text_outside_code_is_still_split(call):
    (sink,), unreadable = _read(call)
    assert unreadable == [] and "arguments_unknown" not in sink
    assert _args(sink) == NON_ASCII_OUTSIDE_CODE[call]


# ----------------------------------------------------------- differential check (15/12, second)
# A differential check against @babel/parser (`experiments/reader_v2_differential.py`, cf10 doc
# section 13) compared every known split of v2 with the parser's argument list, on a generated
# corpus and on every call located in the stored sets. Each class below was a known split that
# differs from the parser's (red on c8b7776b). v2 now uses v1's split only where its lexer reads
# the same boundaries, and its lexer no longer settles the TypeScript and JSX readings below.

# v1's split differs from the lexer's, which is the parser's: the lexer's split is used.
LEXER_OVER_V1 = {
    # The residual of section 12.6: v1 takes the quote inside the template's `${}` for its end.
    "cp.exec(`${a + '`,`'}`)": [(0, "`${a + '`,`'}`", "string")],
    "cp.spawn(`${'`,`' + req.query.cmd}`)": [(0, "`${'`,`' + req.query.cmd}`", "string")],
    # A slot holding only a comment (after a trailing comma, or the only content) is no argument;
    # v1 made it one.
    'cp.exec("ls", /* c */)': [(0, '"ls"', "string")],
    "cp.exec(/* c */)": [],
    'cp.execFile("ls", ["-l"], // c\n  )': [(0, '"ls"', "string"), (1, '["-l"]', "list")],
}


@pytest.mark.parametrize("call", sorted(LEXER_OVER_V1))
def test_v1_s_split_is_used_only_where_the_lexer_reads_the_same_boundaries(call):
    (old,), _ = _read(call, read_javascript_sink_output)
    assert "arguments_unknown" not in old and _args(old) != LEXER_OVER_V1[call], "v1 as it was"
    (sink,), unreadable = _read(call)
    assert unreadable == [] and "arguments_unknown" not in sink
    assert sink["span"] == _full_span(call) and sink["callee"] == old["callee"]
    assert _args(sink) == LEXER_OVER_V1[call]


# Readings a JavaScript, TypeScript or JSX parser does not share: no longer split.
NOW_UNCERTAIN = [
    # A comma between TypeScript type arguments (both readers cut there).
    "cp.exec(new Map<string, number>(), done)",
    "cp.exec(x as Record<string, number>, done)",
    # Two arguments to a JavaScript parser, one (a call with type arguments) to a TypeScript one.
    "cp.exec(a < b, c > (d))",
    # JSX after `await` and after a comparison's `>` (the lexer read `<` as an operator there).
    "cp.exec(await <p>a, b</p>, c, d / e)",
    "cp.exec(y > <p>a, b</p>, c, d / e)",
    # v1 reads the quote of a regular expression after `if (x)` as a string's start: two
    # arguments instead of four. The lexer cannot settle the `/` (the second reading only
    # confirms v1, and here differs from it).
    "cp.exec(a, function () { if (x) /'/.test(y); }, b, function () { if (z) /'/.test(w); })",
    # After a parenthesized TypeScript type and a bodiless `function` (an overload), a statement
    # may begin with a regular expression: their `)` keeps both readings even in the second one.
    "cp.exec(() => { let v: (T)\n/'/.test(a) }, b, () => { let w: (T)\n/'/.test(c) })",
    "cp.exec(() => { function f(x: T)\n/'/.test(a) }, b, () => { function g(y: T)\n/'/.test(c) })",
]


@pytest.mark.parametrize("call", NOW_UNCERTAIN)
def test_readings_a_parser_does_not_share_keep_arguments_unknown(call):
    (sink,), unreadable = _read(call)
    assert unreadable == [] and sink["args"] == [] and sink["arguments_unknown"] is True
    assert sink["span"] == _full_span(call) and sink["callee"] == "cp.exec"


# The cost: v1's split is right, but neither reading of the lexer settles it.
COST = [
    # A `<` and a `>` around a comma: comparisons here (the rule for type arguments is wider).
    "cp.exec(a < b, c > d)",
    # `/` after the `)` of a call's result being called: kept both ways in either reading.
    "cp.exec(f(a)(b) / 2, g(c)(d) / 3)",
]


@pytest.mark.parametrize("call", COST)
def test_a_split_the_lexer_cannot_settle_is_not_taken_from_v1(call):
    (old,), _ = _read(call, read_javascript_sink_output)
    assert "arguments_unknown" not in old and len(old["args"]) == 2
    (sink,), unreadable = _read(call)
    assert unreadable == [] and sink["args"] == [] and sink["arguments_unknown"] is True
    assert sink["span"] == old["span"] and sink["callee"] == old["callee"]
    assert sink["sink_kind"] == old["sink_kind"]


@pytest.mark.parametrize(
    "call",
    [
        # c8b7776b split both (wrongly) with its lexer; v1 leaves them out (the `{` in the line
        # comment), and v2's callee pattern does not allow a comment: the lexer's callee is used.
        "cp /* c */ .exec(new Map<string, number>() // {\n  )",
        "cp /* c */ .exec(await <p>a, b</p>, c, d / e // {\n  )",
    ],
)
def test_a_call_whose_lexer_reading_is_loose_keeps_the_lexer_s_callee(call):
    (sink,), unreadable = _read(call)
    assert unreadable == [] and sink["args"] == [] and sink["arguments_unknown"] is True
    assert sink["callee"] == "cp  .exec" and sink["sink_kind"] == "child_process.exec"
    assert sink["span"] == _full_span(call)


def test_malformed_locator_output_still_raises():
    with pytest.raises(ValueError, match="sink-locator rule"):
        read_javascript_sink_output_v2(
            json.dumps({"results": [{"check_id": "other", "path": "index.js"}]}),
            {"index.js": ""},
        )
    with pytest.raises(ValueError, match="must contain results"):
        read_javascript_sink_output_v2("{}", {})
