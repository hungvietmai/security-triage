import json
from pathlib import Path

import pytest

from app.triage.sinks_javascript import parse_javascript_sink_output

RECORDED = Path(__file__).with_name("fixtures") / "sink-locator-v0-recorded.json"


def _fixture():
    payload = RECORDED.read_text(encoding="utf-8")
    data = json.loads(payload)
    sources = data["sources"]
    return payload, sources


def test_recorded_javascript_locator_finds_all_r1_and_direct_alias_calls():
    payload, sources = _fixture()
    sinks = parse_javascript_sink_output(payload, sources)

    r1 = [sink for sink in sinks if "/r1-feasibility/" in sink["path"]]
    direct = [sink for sink in sinks if sink["path"].endswith("direct-alias/cases.js")]

    assert len(sinks) == 14
    assert len(r1) == 10
    assert len(direct) == 4
    assert {Path(sink["path"]).name for sink in r1} == {
        "01-literal-exec.js",
        "02-folded-exec.js",
        "03-dynamic-exec.js",
        "04-fixed-spawn-shell.js",
        "05-dynamic-spawn-shell.js",
        "06-explicit-interpreter.js",
        "07-dynamic-executable.js",
        "08-fixed-executable-argv.js",
        "09-shelljs-literal.js",
        "10-shelljs-dynamic.js",
    }
    assert [sink["span"]["startLine"] for sink in direct] == [7, 10, 13, 16]


def test_javascript_locator_keeps_constant_commands_and_normalizes_aliases():
    payload, sources = _fixture()
    sinks = parse_javascript_sink_output(payload, sources)

    literal_exec = next(sink for sink in sinks if sink["path"].endswith("01-literal-exec.js"))
    literal_shelljs = next(sink for sink in sinks if sink["path"].endswith("09-shelljs-literal.js"))
    fixed_alias = next(
        sink
        for sink in sinks
        if sink["path"].endswith("direct-alias/cases.js") and sink["span"]["startLine"] == 16
    )
    sync_alias = next(
        sink
        for sink in sinks
        if sink["path"].endswith("direct-alias/cases.js") and sink["span"]["startLine"] == 13
    )

    assert literal_exec["sink_kind"] == "child_process.exec"
    assert literal_exec["args"][0]["text"] == "'printf fixed'"
    assert literal_exec["args"][0]["value_kind"] == "string"

    assert literal_shelljs["sink_kind"] == "shelljs.exec"
    assert literal_shelljs["args"][0]["text"] == "'printf fixed'"

    assert fixed_alias["callee"] == "exec"
    assert fixed_alias["sink_kind"] == "child_process.exec"
    assert fixed_alias["args"][0]["text"] == '"printf hello"'

    assert sync_alias["callee"] == "execSync"
    assert sync_alias["sink_kind"] == "child_process.execSync"


def test_javascript_locator_preserves_spawn_arguments_and_shell_option():
    payload, sources = _fixture()
    sinks = parse_javascript_sink_output(payload, sources)

    spawn = next(sink for sink in sinks if sink["path"].endswith("04-fixed-spawn-shell.js"))
    assert spawn["sink_kind"] == "child_process.spawn"
    assert [arg["value_kind"] for arg in spawn["args"]] == ["string", "list", "dict"]
    assert spawn["args"][0]["text"] == "'printf'"
    assert spawn["args"][1]["text"] == "['fixed']"
    assert spawn["args"][2]["text"] == "{shell: true}"


def test_javascript_locator_rejects_unknown_or_missing_source_result():
    payload, sources = _fixture()
    data = json.loads(payload)
    data["results"][0]["check_id"] = "other-rule"

    try:
        parse_javascript_sink_output(json.dumps(data), sources)
    except ValueError as exc:
        assert str(exc) == "Unexpected JavaScript sink-locator rule"
    else:
        raise AssertionError("unexpected rule was accepted")

    data = json.loads(payload)
    missing_path = data["results"][0]["path"]
    del sources[missing_path]
    try:
        parse_javascript_sink_output(json.dumps(data), sources)
    except ValueError as exc:
        assert str(exc) == "Semgrep result path is missing from source contents"
    else:
        raise AssertionError("missing source was accepted")


def _one_result(source, call, check_id):
    start_offset = source.index(call)
    before = source[:start_offset]
    start_line = before.count("\n") + 1
    start_col = len(before.rsplit("\n", 1)[-1].encode()) + 1
    end_offset = start_offset + len(call.encode())
    end_before = source.encode()[:end_offset].decode()
    end_line = end_before.count("\n") + 1
    end_col = len(end_before.rsplit("\n", 1)[-1].encode()) + 1
    path = "synthetic.js"
    payload = json.dumps(
        {
            "results": [
                {
                    "check_id": check_id,
                    "path": path,
                    "start": {
                        "line": start_line,
                        "col": start_col,
                        "offset": start_offset,
                    },
                    "end": {
                        "line": end_line,
                        "col": end_col,
                        "offset": end_offset,
                    },
                }
            ]
        }
    )
    return payload, {path: source}


def test_javascript_reader_resolves_import_and_destructured_aliases():
    imported = """\
import { spawnSync as launch } from 'child_process';
launch("echo", ["x"], true);
"""
    payload, sources = _one_result(
        imported,
        'launch("echo", ["x"], true)',
        "sink-locator-v0-child-process-import-alias",
    )
    sink = parse_javascript_sink_output(payload, sources)[0]
    assert sink["callee"] == "launch"
    assert sink["sink_kind"] == "child_process.spawnSync"
    assert [arg["value_kind"] for arg in sink["args"]] == ["string", "list", "bool"]
    assert sink["args"][2]["literal_bool"] is True

    destructured = """\
const { execFile: runFile } = require('child_process');
runFile("echo", ["x"]);
"""
    payload, sources = _one_result(
        destructured,
        'runFile("echo", ["x"])',
        "sink-locator-v0-child-process-direct-require",
    )
    sink = parse_javascript_sink_output(payload, sources)[0]
    assert sink["callee"] == "runFile"
    assert sink["sink_kind"] == "child_process.execFile"
    assert sink["args"][1]["text"] == '["x"]'


def test_javascript_reader_validates_semgrep_shape_offsets_and_call_expression():
    payload, sources = _fixture()

    for bad_payload, expected in (
        ("[]", "Semgrep locator output must be an object"),
        (json.dumps({}), "Semgrep locator output must contain results"),
        (json.dumps({"results": [1]}), "Semgrep result must be an object"),
    ):
        try:
            parse_javascript_sink_output(bad_payload, sources)
        except ValueError as exc:
            assert str(exc) == expected
        else:
            raise AssertionError(f"invalid payload accepted: {bad_payload}")

    data = json.loads(payload)
    data["results"][0]["start"] = None
    try:
        parse_javascript_sink_output(json.dumps(data), sources)
    except ValueError as exc:
        assert str(exc) == "start must be an object"
    else:
        raise AssertionError("missing start object was accepted")

    data = json.loads(payload)
    data["results"][0]["start"]["line"] = True
    try:
        parse_javascript_sink_output(json.dumps(data), sources)
    except ValueError as exc:
        assert str(exc) == "start must contain integer line/col/offset"
    else:
        raise AssertionError("boolean line was accepted as an integer")

    data = json.loads(payload)
    data["results"][0]["end"]["offset"] = 10**9
    try:
        parse_javascript_sink_output(json.dumps(data), sources)
    except ValueError as exc:
        assert str(exc) == "Semgrep byte offsets are outside the source file"
    else:
        raise AssertionError("out-of-range byte offset was accepted")

    source = "const value = 1;\n"
    payload = json.dumps(
        {
            "results": [
                {
                    "check_id": "sink-locator-v0-child-process-namespace",
                    "path": "synthetic.js",
                    "start": {"line": 1, "col": 1, "offset": 0},
                    "end": {"line": 1, "col": 6, "offset": 5},
                }
            ]
        }
    )
    try:
        parse_javascript_sink_output(payload, {"synthetic.js": source})
    except ValueError as exc:
        assert str(exc) == "Located JavaScript sink is not a call expression"
    else:
        raise AssertionError("non-call locator result was accepted")


@pytest.mark.parametrize(
    ("source", "call", "rule", "callee", "kind", "arguments"),
    [
        (
            "var cp = require('child_process');\nvar run = cp.exec;\nrun('pkill -f ' + name);\n",
            "run('pkill -f ' + name)",
            "member-alias",
            "run",
            "child_process.exec",
            ["'pkill -f ' + name"],
        ),
        (
            "const util = require('util');\n"
            "const execAsync = util.promisify(require('child_process').exec);\n"
            "execAsync(cmd);\n",
            "execAsync(cmd)",
            "promisified",
            "execAsync",
            "child_process.exec",
            ["cmd"],
        ),
        (
            "require('child_process').execSync(cmd, { cwd: dir });\n",
            "require('child_process').execSync(cmd, { cwd: dir })",
            "inline-require",
            "require('child_process').execSync",
            "child_process.execSync",
            ["cmd", "{ cwd: dir }"],
        ),
        (
            # The binding renames the function: the name alone would say exec.
            "exec = require('child_process').execSync;\nexec(command);\n",
            "exec(command)",
            "member-alias",
            "exec",
            "child_process.execSync",
            ["command"],
        ),
        (
            'const cp_1 = require("child_process");\n(0, cp_1.exec)(cmd);\n',
            "(0, cp_1.exec)(cmd)",
            "namespace",
            "(0, cp_1.exec)",
            "child_process.exec",
            ["cmd"],
        ),
        (
            "const cp = require('node:child_process');\nconst start = cp.spawn;\n"
            "start('tar', ['-xf', file]);\n",
            "start('tar', ['-xf', file])",
            "member-alias",
            "start",
            "child_process.spawn",
            ["'tar'", "['-xf', file]"],
        ),
    ],
)
def test_javascript_reader_resolves_the_forms_the_v1_locator_adds(
    source, call, rule, callee, kind, arguments
):
    payload, sources = _one_result(source, call, f"rules.sink-locator-v1-child-process-{rule}")
    (sink,) = parse_javascript_sink_output(payload, sources)
    assert (sink["callee"], sink["sink_kind"]) == (callee, kind)
    assert [argument["text"] for argument in sink["args"]] == arguments


def test_javascript_reader_rejects_a_locator_version_it_does_not_know():
    payload, sources = _one_result("x(y);\n", "x(y)", "rules.sink-locator-v9-child-process")
    with pytest.raises(ValueError, match="Unexpected JavaScript sink-locator rule"):
        parse_javascript_sink_output(payload, sources)


def test_a_call_reported_by_two_locator_rules_is_one_sink():
    source = "const { execSync: run } = require('child_process');\nrun(cmd);\n"
    first, sources = _one_result(source, "run(cmd)", "rules.sink-locator-v1-child-process-x")
    second, _ = _one_result(source, "run(cmd)", "rules.sink-locator-v1-v0form-child-process-y")
    merged = json.dumps({"results": json.loads(first)["results"] + json.loads(second)["results"]})
    (sink,) = parse_javascript_sink_output(merged, sources)
    assert (sink["callee"], sink["sink_kind"]) == ("run", "child_process.execSync")


@pytest.mark.parametrize(
    ("source", "call", "callee", "kind"),
    [
        (
            "const { exec } = require('child_process');\n"
            "const { promisify } = require('util');\n"
            "const execAsync = promisify(exec);\n"
            "execAsync(`npm view ${name} versions --json`);\n",
            "execAsync(`npm view ${name} versions --json`)",
            "execAsync",
            "child_process.exec",
        ),
        (
            "import { execFile as run } from 'node:child_process';\n"
            "import * as util from 'util';\n"
            "const runAsync = util.promisify(run);\n"
            "runAsync('ls', [file]);\n",
            "runAsync('ls', [file])",
            "runAsync",
            "child_process.execFile",
        ),
        (
            "const { execFile: picked } = require('child_process');\n"
            "const pickedAsync = promisify(picked);\n"
            "pickedAsync('ls', [file]);\n",
            "pickedAsync('ls', [file])",
            "pickedAsync",
            "child_process.execFile",
        ),
    ],
)
def test_javascript_reader_resolves_the_form_the_v2_locator_adds(source, call, callee, kind):
    rule = "rules.sink-locator-v2-child-process-promisified-binding"
    payload, sources = _one_result(source, call, rule)
    (sink,) = parse_javascript_sink_output(payload, sources)
    assert (sink["callee"], sink["sink_kind"]) == (callee, kind)


def test_a_result_of_an_earlier_locator_is_read_as_before():
    # promisify() of a destructured member is a v2 form: a v1 result keeps v1's reading.
    source = (
        "const { exec } = require('child_process');\n"
        "const execAsync = promisify(exec);\n"
        "execAsync(cmd);\n"
    )
    rule = "rules.sink-locator-v1-child-process-x"
    payload, sources = _one_result(source, "execAsync(cmd)", rule)
    (sink,) = parse_javascript_sink_output(payload, sources)
    assert sink["sink_kind"] == "child_process.unresolved"
