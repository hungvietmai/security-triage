"""The JavaScript locator never guesses an argument split it cannot trust (candidate int2, S6).

The reader splits a located call's text into callee and arguments by following quotes and
brackets. It did not follow comments or regular-expression literals, and it took any argument
starting with `[` for an array literal, so a comment holding a parenthesis (or a regular
expression holding a comma) moved argument boundaries: a call inside a callback could be read as
part of the first argument, and a constant-command proof of the outer call then covered an alert
that belongs to the inner one. Such a call STAYS LOCATED (S6b: its span and so its unit
geometry are unchanged, tool agreement at the call is kept) and only its ARGUMENTS are
unknown: `args` is empty and `arguments_unknown` is set, so no argument-based proof (rule
G4's constant command, per-argument evidence) can be
established for it. A call the reader cannot take apart at all is still left out as unreadable.
Calls it can read are read as before.
"""

import json

import pytest

from app.triage.sinks_javascript import read_javascript_sink_output

RULE = "rules.sink-locator-v1-child-process-namespace"


def _point(source: str, offset: int) -> dict[str, int]:
    before = source[:offset]
    return {
        "line": before.count("\n") + 1,
        "col": len(before.rsplit("\n", 1)[-1]) + 1,
        "offset": offset,
    }


def _read(call: str):
    source = f"const cp = require('child_process');\nfunction f(req, s) {{\n  {call};\n}}\n"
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
    return read_javascript_sink_output(payload, {"index.js": source})


UNSPLITTABLE = [
    # The reviewer's input: a comment with a parenthesis hides the end of the first argument.
    'cp.exec(/* ( */ "echo ok", () => other.execFile("sh", ["-c", req.query.cmd]) /* ) */)',
    'cp.exec("ls", /* ) */ cb)',
    'cp.exec("ls", // )\n    cb)',
    'cp.exec("ls" /* , */ + req.query.x)',
    # A regular expression holding a comma at the top level of the argument list.
    'cp.exec(/,/.test(s) ? "a" : "b", cb)',
    'cp.exec("ls " + s.replace(/[(]/g, ""))',
    # An "array" argument that is not a pure array literal.
    'cp.execFile("ls", ["-l"].map(() => other.execFileSync("sh", ["-c", req.query.cmd])))',
    'cp.execFile("ls", ["-l"].concat(req.query.args))',
]
READABLE = [
    'cp.exec("ls -l")',
    'cp.exec("ls " + req.query.dir, (e, out) => done(out))',
    'cp.execFile("ls", ["-l", "-a"])',
    'cp.execFile("ls", ["-l", req.query.dir], opts)',
    'cp.exec("curl http://example.com/a//b")',
    "cp.exec(`ls ${dir} // not a comment`)",
    'cp.exec("ls " + (s / 2) + "/ x")',
    'cp.exec("ls", (e, out) => done(out.split("/")))',
]


@pytest.mark.parametrize("call", UNSPLITTABLE)
def test_a_call_whose_arguments_cannot_be_split_with_certainty_stays_located_with_unknown_arguments(
    call,
):
    sinks, unreadable = _read(call)
    # Either located with unknown arguments, or (as before) not a call the reader can take apart.
    assert len(sinks) + len(unreadable) == 1
    for sink in sinks:
        assert sink["args"] == [] and sink.get("arguments_unknown") is True
        assert sink["span"]["startLine"] == 3


LOCATED = [UNSPLITTABLE[0], UNSPLITTABLE[3], UNSPLITTABLE[4], UNSPLITTABLE[6], UNSPLITTABLE[7]]


@pytest.mark.parametrize("call", LOCATED)
def test_the_reviewers_and_the_array_shapes_stay_located(call):
    sinks, unreadable = _read(call)
    assert unreadable == [] and len(sinks) == 1 and sinks[0]["args"] == []


@pytest.mark.parametrize("call", READABLE)
def test_a_call_that_can_be_split_is_read_as_before(call):
    sinks, unreadable = _read(call)
    assert unreadable == [] and len(sinks) == 1
    assert sinks[0]["args"] and "arguments_unknown" not in sinks[0], call


def test_the_split_of_a_plain_call_is_unchanged():
    (sink,), _ = _read('cp.execFile("ls", ["-l", req.query.dir], opts)')
    assert [(a["position"], a["text"], a["value_kind"]) for a in sink["args"]] == [
        (0, '"ls"', "string"),
        (1, '["-l", req.query.dir]', "list"),
        (2, "opts", "name"),
    ]
