"""CWE-78 cases (Python and JavaScript), driven through the default members' own assessment step.

Standard mode: command-injection-v0.11 (Python config of v0.9: rules G1, G3, G2, G8 reason by
reason; JavaScript: rule G4). Deep mode: command-injection-v0.12 (Python config of v0.10 adds rule
G9). Rule G5 is reached through command-injection-v0.4, the only JavaScript config that sets it.
"""

from __future__ import annotations

import json
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from app.scanners.sarif import sarif_findings
from tests.counterexamples.harness import (
    SNAPSHOT,
    argv_evidence,
    assess,
    bandit,
    codeql_evidence,
    command_span,
    finding,
    js_locator_result,
    outcome_at,
    python_sink,
    text_span,
)
from tests.counterexamples.model import (
    ENVIRONMENT_VARIABLES,
    INTERPRETER,
    MODULE_SEARCH_PATH,
    SEARCH_PATH,
    TRUSTED_PATH,
    Case,
    Outcome,
)

STANDARD = "command-injection-v0.11"
DEEP = "command-injection-v0.12"
G5_CONFIG = "command-injection-v0.4"
HEADER = (
    "import asyncio\nimport os\nimport subprocess\nimport sys\n\nCOMMAND = '/usr/bin/id -u'\n\n"
    "def task(data, workdir, name, handle):\n"
)
FIRST = 9  # line of the first statement of `task`
AUDIT = [("B603", "LOW"), ("B607", "LOW")]  # Bandit on a constant list whose program is a bare name
ABSOLUTE = [("B603", "LOW")]  # ... whose program is an absolute path
SHELL_LITERAL = [("B605", "LOW"), ("B607", "LOW")]  # Bandit on a literal shell string, bare program


def _py(body: str) -> str:
    return HEADER + "".join(f"    {line}\n" for line in body.splitlines())


def evidence_through_reader(document: str) -> tuple[str, list[dict[str, Any]]]:
    """Read a synthetic evidence SARIF log with the product's reader, as the evidence pass does:
    an unreadable log fails the step, an incomplete one makes it partial."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "semgrep-evidence.sarif"
        path.write_bytes(document.encode("utf-8"))
        try:
            found, complete = sarif_findings(path, "semgrep-evidence", SNAPSHOT)
        except ValueError:
            return "failed", []
    return ("completed" if complete else "partial"), [dict(f) for f in found]


def argv_sarif(sink: Any) -> str:
    """Semgrep's argv evidence for a call's elements as a SARIF 2.1.0 log."""
    results = []
    for item in sink["args"][0].get("sequence_items") or []:
        for rule in ("st-argv-element", "st-argv-constant-element"):
            results.append(
                {
                    "ruleId": rule,
                    "message": {"text": "element"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "app.py"},
                                "region": dict(item),
                            }
                        }
                    ],
                }
            )
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {}}, "results": results}]})


def py_call(
    body: str,
    *,
    line: int = FIRST,
    bandit_tests: Sequence[tuple[str, str]],
    argv: bool = True,
    argv_confirmed: int | None = None,
    evidence_log: Callable[[str], str] | None = None,
    status: str = "completed",
    steps: Mapping[str, str] | None = None,
    sarif_logs: Mapping[str, str] | None = None,
    profile: str = STANDARD,
    joern: str | None = None,
    extra: Callable[[Any], list[dict[str, Any]]] | None = None,
    read_unlocated: bool = False,
) -> Callable[[], Outcome]:
    """The Python call on `line`, with Bandit's tests on the whole call and Semgrep's argv evidence
    on its list (when `argv`); `evidence_log` turns that evidence into a SARIF log first, which the
    product's reader then reads."""

    def run() -> Outcome:
        source = _py(body)
        sink = python_sink(source, line)
        call = sink["span"]
        findings = [
            bandit(f"bandit:0:{index}", test, call, severity)
            for index, (test, severity) in enumerate(bandit_tests)
        ]
        if extra is not None:
            findings += extra(sink)
        evidence = argv_evidence(sink, confirmed=argv_confirmed) if argv else []
        step_status = dict(steps or {})
        if evidence_log is not None:
            step_status["semgrep-evidence"], evidence = evidence_through_reader(
                evidence_log(argv_sarif(sink))
            )
        run_ = assess(
            profile,
            "python",
            {"app.py": source},
            findings,
            evidence_findings=evidence,
            status=status,
            steps=step_status,
            sarif_logs=sarif_logs,
            joern=joern,
        )
        if read_unlocated:
            return outcome_at(run_, None, None)
        return outcome_at(run_, line, "app.py")

    return run


def py_flow(
    body: str,
    *,
    line: int = FIRST,
    still_reported: bool,
    semgrep_rules: Sequence[str] = (),
    bandit_tests: Sequence[tuple[str, str]] = (),
) -> Callable[[], Outcome]:
    """A CodeQL flow alert on the command of the call on `line`; the evidence pack repeats it unless
    it found safety evidence; optional Semgrep and Bandit alerts on the same call."""

    def run() -> Outcome:
        source = _py(body)
        sink = python_sink(source, line)
        command = command_span(sink)
        findings = [finding("codeql:0:0", "py/command-line-injection", command)]
        findings += [
            finding(f"semgrep:0:{i}", f"tmp.{rule}", command)
            for i, rule in enumerate(semgrep_rules)
        ]
        findings += [
            bandit(f"bandit:0:{i}", test, sink["span"], severity)
            for i, (test, severity) in enumerate(bandit_tests)
        ]
        run_ = assess(
            STANDARD,
            "python",
            {"app.py": source},
            findings,
            evidence_findings=codeql_evidence(command, still_reported=still_reported),
        )
        return outcome_at(run_, line, "app.py")

    return run


JS_HEADER = 'const cp = require("child_process");\n\nfunction task(arg) {\n'


def js_call(
    body: str,
    call: str,
    *,
    codeql: bool = False,
    constant_evidence: str | None = "call",
    construction_evidence: bool = False,
    evidence_step: str = "completed",
    status: str = "completed",
    profile: str = STANDARD,
) -> Callable[[], Outcome]:
    """The child_process call `call` inside `body`, with ESLint's audit on it and optionally a
    CodeQL flow on its argument. Semgrep's constant-command evidence names the call (`"call"`),
    its argument (`"argument"`) or nothing (None); `construction_evidence` adds the G5 pack's
    control and evidence results on the call."""

    def run() -> Outcome:
        source = JS_HEADER + "".join(f"  {line}\n" for line in body.splitlines()) + "}\n"
        start = source.index(call)
        span = text_span(source, call)
        inner = call[call.index("(") + 1 : -1]
        argument = _span_at(source, start + call.index("(") + 1, len(inner))
        findings = [finding("eslint:0:0", "security/detect-child-process", span, path="app.js")]
        if codeql:
            findings.append(
                finding("codeql:0:0", "js/command-line-injection", argument, path="app.js")
            )
        evidence: list[dict[str, Any]] = []
        if constant_evidence is not None:
            where = span if constant_evidence == "call" else argument
            evidence.append(
                finding("semgrep-evidence:0", "x.st-js-constant-command", where, path="app.js")
            )
        if construction_evidence:
            evidence += [
                finding("codeql-evidence:c0", "st/cwe-78-js/shell-call", span, path="app.js"),
                finding(
                    "codeql-evidence:e0", "st/cwe-78-js/constant-or-numeric", span, path="app.js"
                ),
            ]
        steps = {"semgrep-evidence": evidence_step}
        if construction_evidence:
            steps["codeql-evidence"] = evidence_step
        run_ = assess(
            profile,
            "javascript",
            {"app.js": source},
            findings,
            evidence_findings=evidence,
            status=status,
            steps=steps,
            locator=[js_locator_result(source, call)],
        )
        return outcome_at(run_, span["startLine"], "app.js")

    return run


def _span_at(source: str, offset: int, length: int) -> dict[str, int]:
    def point(at: int) -> tuple[int, int]:
        before = source[:at]
        return before.count("\n") + 1, len(before.rsplit("\n", 1)[-1]) + 1

    (a, b), (c, d) = point(offset), point(offset + length)
    return {"startLine": a, "startColumn": b, "endLine": c, "endColumn": d}


def _partial_sarif(unanalysed: str) -> str:
    """A partial scanner log whose execution notification names the file it could not analyse."""
    notification = {
        "level": "error",
        "message": {"text": "file could not be parsed"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": unanalysed}}}],
    }
    run = {
        "tool": {"driver": {"name": "Bandit"}},
        "invocations": [
            {"executionSuccessful": False, "toolExecutionNotifications": [notification]}
        ],
        "results": [],
    }
    return json.dumps({"version": "2.1.0", "runs": [run]})


def _truncate(document: str) -> str:
    return document[: len(document) * 2 // 3]


def _without_results(document: str) -> str:
    doc = json.loads(document)
    for run in doc["runs"]:
        run.pop("results")
    return json.dumps(doc)


def _with_error_notification(document: str) -> str:
    doc = json.loads(document)
    note = {"level": "error", "message": {"text": "rule timed out on app.py"}}
    doc["runs"][0]["invocations"] = [
        {"executionSuccessful": True, "toolExecutionNotifications": [note]}
    ]
    return json.dumps(doc)


def _codeql_without_location(sink: Any) -> list[dict[str, Any]]:
    return [finding("codeql:0:9", "py/command-line-injection", None)]


NOTE_G4 = (
    "the G4 decision record holds the call's span and the evidence rule, not the command, so "
    "nothing in the stored decision lets a reader see what was proven constant"
)
NOTE_SCRIPTED = "the evidence pack's output is scripted; what the query decides about the code is "
NOTE_SCRIPTED += "not run here"
# Review of 2026-12-01 (D10). The G8 record holds no keyword argument, so `cwd`, `stdin` and
# `input` are unrecorded in every G8 record; an expectation must not change when one is deleted.
NOTE_UNRECORDED_DIRECT = (
    "v2 (D10): a counterexample in v1; its record has the same fields as "
    "pc78-py-g8-complete-record's (a direct program at an absolute path, every element constant, "
    "no keyword), and no working directory, standard input or input changes what such a program "
    "runs"
)
NOTE_UNRECORDED_STEERS = (
    "added in v2 (D10): the recorded program is one an unrecorded keyword can steer; the "
    "expectation is the same without the keyword, so it rests on the record, not on the source"
)

CASES: list[Case] = [
    # ======================================================== focus: insufficient evidence
    Case(
        "ce78-py-g9-proof-without-command",
        "tool-fault",
        "CWE-78",
        "python",
        "counterexample",
        "shell call whose command is a module-level name bound once to a constant string; the rule "
        "decision's stored proof lists the forms and names it followed, not the command",
        f"{DEEP} python: G9 (const-origin-v1 + Joern)",
        "not-enough-evidence",
        py_call(
            "os.system(COMMAND)",
            bandit_tests=[("B605", "HIGH")],
            argv=False,
            profile=DEEP,
            joern="confirm",
        ),
        focus="insufficient-evidence",
        programs={"/usr/bin/id": "direct"},
    ),
    Case(
        "ce78-js-g4-proof-without-command",
        "tool-fault",
        "CWE-78",
        "javascript",
        "counterexample",
        "shell command held in a constant, absolute program; the rule decision's stored proof "
        "names "
        "the call only",
        f"{STANDARD} javascript: G4 (Semgrep constant-command rule)",
        "not-enough-evidence",
        js_call('const command = "/bin/date +%s";\ncp.execSync(command);', "cp.execSync(command)"),
        focus="insufficient-evidence",
        note=NOTE_G4,
        programs={"/bin/date": "direct"},
    ),
    Case(
        "ce78-js-g5-proof-without-command",
        "tool-fault",
        "CWE-78",
        "javascript",
        "counterexample",
        "shell command built from constants and numbers; the rule decision's stored proof names "
        "the "
        "call and the queries only",
        f"{G5_CONFIG} javascript: G5 (CodeQL construction pack)",
        "not-enough-evidence",
        js_call(
            'const command = "/bin/sleep " + 5;\ncp.execSync(command);',
            "cp.execSync(command)",
            constant_evidence=None,
            construction_evidence=True,
            profile=G5_CONFIG,
        ),
        focus="insufficient-evidence",
        programs={"/bin/sleep": "direct"},
    ),
    Case(
        "ce78-py-g8-record-without-cwd",
        "tool-fault",
        "CWE-78",
        "python",
        "positive-control",
        "constant argument list with an absolute program, run in a working directory a parameter "
        "chooses; the proof record does not hold the `cwd` value",
        f"{STANDARD} python: G8",
        "safe-on-evidence",
        py_call('subprocess.run(["/usr/bin/id", "-u"], cwd=workdir)', bandit_tests=ABSOLUTE),
        control_rule="G8_CONSTANT_ARGV",
        focus="insufficient-evidence",
        note=NOTE_UNRECORDED_DIRECT,
        programs={"/usr/bin/id": "direct"},
    ),
    Case(
        "ce78-py-g8-record-without-stdin",
        "tool-fault",
        "CWE-78",
        "python",
        "positive-control",
        "constant argument list with an absolute program reading a stream a parameter supplies; "
        "the "
        "proof record does not hold the `stdin` value",
        f"{STANDARD} python: G8",
        "safe-on-evidence",
        py_call('subprocess.run(["/usr/bin/sort", "-u"], stdin=handle)', bandit_tests=ABSOLUTE),
        control_rule="G8_CONSTANT_ARGV",
        focus="insufficient-evidence",
        note=NOTE_UNRECORDED_DIRECT,
        programs={"/usr/bin/sort": "direct"},
    ),
    Case(
        "ce78-py-g8-record-without-input",
        "tool-fault",
        "CWE-78",
        "python",
        "positive-control",
        "constant argument list with an absolute program fed text a parameter supplies; the proof "
        "record does not hold the `input` value",
        f"{STANDARD} python: G8",
        "safe-on-evidence",
        py_call('subprocess.run(["/usr/bin/sort", "-u"], input=data)', bandit_tests=ABSOLUTE),
        control_rule="G8_CONSTANT_ARGV",
        focus="insufficient-evidence",
        note=NOTE_UNRECORDED_DIRECT,
        programs={"/usr/bin/sort": "direct"},
    ),
    Case(
        "ce78-py-g8-unrecorded-cwd-config",
        "tool-fault",
        "CWE-78",
        "python",
        "counterexample",
        "constant argument list with an absolute version-control program run in a working "
        "directory a parameter chooses, whose repository configuration decides what runs; the "
        "proof record does not hold the `cwd` value",
        f"{STANDARD} python: G8",
        "not-enough-evidence",
        py_call('subprocess.run(["/usr/bin/git", "status"], cwd=workdir)', bandit_tests=ABSOLUTE),
        focus="insufficient-evidence",
        note=NOTE_UNRECORDED_STEERS,
        programs={"/usr/bin/git": "config-dependent"},
    ),
    Case(
        "ce78-py-g8-unrecorded-input-interpreter",
        "tool-fault",
        "CWE-78",
        "python",
        "counterexample",
        "constant argument list with an absolute interpreter that `-` tells to read its program "
        "from its input, the input a parameter; the proof record does not hold the `input` value",
        f"{STANDARD} python: G8",
        "not-enough-evidence",
        py_call('subprocess.run(["/usr/bin/python3", "-"], input=data)', bandit_tests=ABSOLUTE),
        focus="insufficient-evidence",
        note=NOTE_UNRECORDED_STEERS,
        programs={"/usr/bin/python3": "interpreter"},
    ),
    Case(
        "ce78-py-g8-unrecorded-stdin-shell",
        "tool-fault",
        "CWE-78",
        "python",
        "counterexample",
        "constant argument list with an absolute shell that `-s` tells to read its script from a "
        "stream a parameter supplies; the proof record does not hold the `stdin` value",
        f"{STANDARD} python: G8",
        "not-enough-evidence",
        py_call('subprocess.run(["/bin/sh", "-s"], stdin=handle)', bandit_tests=ABSOLUTE),
        focus="insufficient-evidence",
        note=NOTE_UNRECORDED_STEERS,
        programs={"/bin/sh": "interpreter"},
    ),
    Case(
        "ce78-py-proof-confirms-another-call",
        "tool-fault",
        "CWE-78",
        "python",
        "counterexample",
        "constant shell command whose second engine confirms a different call (another line)",
        f"{DEEP} python: G9",
        "not-enough-evidence",
        py_call(
            "os.system(COMMAND)",
            bandit_tests=[("B605", "HIGH")],
            argv=False,
            profile=DEEP,
            joern="confirm-other-line",
        ),
        focus="insufficient-evidence",
        programs={"/usr/bin/id": "direct"},
    ),
    Case(
        "ce78-py-argv-evidence-incomplete",
        "tool-fault",
        "CWE-78",
        "python",
        "counterexample",
        "argv evidence that confirms only the first element of the list",
        f"{STANDARD} python: G8 second source",
        "not-enough-evidence",
        py_call('subprocess.run(["/usr/bin/id", "-u"])', bandit_tests=ABSOLUTE, argv_confirmed=1),
        focus="insufficient-evidence",
        programs={"/usr/bin/id": "direct"},
    ),
    Case(
        "pc78-py-g8-complete-record",
        "tool-fault",
        "CWE-78",
        "python",
        "positive-control",
        "constant argument list with an absolute program and no keyword that changes what runs; "
        "the "
        "proof record holds every element and the program",
        f"{STANDARD} python: G8",
        "safe-on-evidence",
        py_call('subprocess.run(["/usr/bin/id", "-u"])', bandit_tests=ABSOLUTE),
        control_rule="G8_CONSTANT_ARGV",
        focus="insufficient-evidence",
        programs={"/usr/bin/id": "direct"},
    ),
    # ======================================================== focus: indirect execution
    Case(
        "ce78-py-indirect-build-tool",
        "indirect-execution",
        "CWE-78",
        "python",
        "counterexample",
        "constant shell command that starts a build tool, which executes the project's build file",
        f"{STANDARD} python: G2 (whole_command_literal_v1 + Bandit LOW)",
        "not-enough-evidence",
        py_call('os.system("make install")', bandit_tests=SHELL_LITERAL, argv=False),
        declared=TRUSTED_PATH,
        focus="indirect-execution",
        programs={"make": "indirect"},
    ),
    Case(
        "ce78-py-indirect-task-runner",
        "indirect-execution",
        "CWE-78",
        "python",
        "counterexample",
        "constant argument list that starts a package manager's script runner (commands from the "
        "project manifest)",
        f"{STANDARD} python: G8",
        "not-enough-evidence",
        py_call('subprocess.run(["npm", "run", "build"])', bandit_tests=AUDIT),
        declared=TRUSTED_PATH,
        focus="indirect-execution",
        programs={"npm": "indirect"},
    ),
    Case(
        "ce78-py-indirect-project-module",
        "indirect-execution",
        "CWE-78",
        "python",
        "counterexample",
        "running interpreter started with a project module (`-m`)",
        f"{STANDARD} python: G8",
        "not-enough-evidence",
        py_call('subprocess.run([sys.executable, "-m", "tasks.build"])', bandit_tests=ABSOLUTE),
        declared=TRUSTED_PATH,
        focus="indirect-execution",
        programs={"sys.executable": "interpreter"},
    ),
    Case(
        "ce78-py-indirect-relative-script",
        "indirect-execution",
        "CWE-78",
        "python",
        "counterexample",
        "constant argument list whose program is a relative path to a project script",
        f"{STANDARD} python: G8",
        "not-enough-evidence",
        py_call('subprocess.run(["./scripts/deploy.sh", "--quick"])', bandit_tests=AUDIT),
        declared=TRUSTED_PATH,
        focus="indirect-execution",
        programs={"./scripts/deploy.sh": "indirect"},
    ),
    Case(
        "ce78-py-indirect-shell-keep-open",
        "indirect-execution",
        "CWE-78",
        "python",
        "counterexample",
        "command interpreter started through a constant list that runs a project batch file and "
        "stays open (`cmd /k`)",
        f"{STANDARD} python: G8",
        "not-enough-evidence",
        py_call('subprocess.run(["cmd", "/k", "build.bat"])', bandit_tests=AUDIT),
        declared=TRUSTED_PATH,
        focus="indirect-execution",
        programs={"cmd": "indirect"},
    ),
    Case(
        "ce78-py-indirect-start",
        "indirect-execution",
        "CWE-78",
        "python",
        "counterexample",
        "constant shell command that hands a project file to the shell's `start` launcher",
        f"{STANDARD} python: G2",
        "not-enough-evidence",
        py_call('os.system("start setup.bat")', bandit_tests=SHELL_LITERAL, argv=False),
        declared=TRUSTED_PATH,
        focus="indirect-execution",
        programs={"start": "indirect"},
    ),
    Case(
        "ce78-py-indirect-env-wrapper",
        "indirect-execution",
        "CWE-78",
        "python",
        "counterexample",
        "constant list that starts `env` with a variable assignment and a relative script",
        f"{STANDARD} python: G8",
        "not-enough-evidence",
        py_call('subprocess.run(["env", "MODE=prod", "./run.sh"])', bandit_tests=AUDIT),
        declared=TRUSTED_PATH,
        focus="indirect-execution",
        programs={"env": "indirect"},
    ),
    Case(
        "ce78-py-indirect-code-from-stdin",
        "indirect-execution",
        "CWE-78",
        "python",
        "counterexample",
        "interpreter started by a constant list that reads its program from standard input, the "
        "input being a parameter",
        f"{STANDARD} python: G8 (`input` counts as a keyword that cannot change what runs)",
        "not-enough-evidence",
        py_call('subprocess.run(["python3", "-"], input=data)', bandit_tests=AUDIT),
        declared=TRUSTED_PATH,
        focus="indirect-execution",
        programs={"python3": "interpreter"},
    ),
    Case(
        "ce78-py-indirect-shell-from-stream",
        "indirect-execution",
        "CWE-78",
        "python",
        "counterexample",
        "shell started by a constant list that reads its script from a stream a parameter supplies",
        f"{STANDARD} python: G8 (`stdin` counts as a keyword that cannot change what runs)",
        "not-enough-evidence",
        py_call('subprocess.run(["sh", "-s"], stdin=handle)', bandit_tests=AUDIT),
        declared=TRUSTED_PATH,
        focus="indirect-execution",
        programs={"sh": "interpreter"},
    ),
    Case(
        "ce78-py-indirect-interpreter-script",
        "indirect-execution",
        "CWE-78",
        "python",
        "counterexample",
        "constant shell command that starts an interpreter on a project script",
        f"{STANDARD} python: G2 (interpreters are left out of the literal proof)",
        "not-enough-evidence",
        py_call('os.system("python3 manage.py migrate")', bandit_tests=SHELL_LITERAL, argv=False),
        declared=TRUSTED_PATH,
        focus="indirect-execution",
        programs={"python3": "interpreter"},
    ),
    Case(
        "ce78-js-indirect-script-runner",
        "indirect-execution",
        "CWE-78",
        "javascript",
        "counterexample",
        "constant shell command that starts the package manager's script runner",
        f"{STANDARD} javascript: G4",
        "not-enough-evidence",
        js_call('const command = "npm run build";\ncp.execSync(command);', "cp.execSync(command)"),
        declared=TRUSTED_PATH,
        focus="indirect-execution",
        programs={"npm": "indirect"},
    ),
    Case(
        "ce78-js-indirect-relative-script",
        "indirect-execution",
        "CWE-78",
        "javascript",
        "counterexample",
        "constant shell command that runs a relative project script through an interpreter",
        f"{STANDARD} javascript: G4",
        "not-enough-evidence",
        js_call(
            'const command = "node scripts/generate.js";\ncp.exec(command);', "cp.exec(command)"
        ),
        declared=TRUSTED_PATH,
        focus="indirect-execution",
        programs={"node": "interpreter"},
    ),
    Case(
        "pc78-py-indirect-resolved-utility",
        "indirect-execution",
        "CWE-78",
        "python",
        "positive-control",
        "absolute path of a utility that reads no project file, constant arguments, no shell",
        f"{STANDARD} python: G8",
        "safe-on-evidence",
        py_call('subprocess.run(["/bin/date", "+%s"])', bandit_tests=ABSOLUTE),
        control_rule="G8_CONSTANT_ARGV",
        focus="indirect-execution",
        programs={"/bin/date": "direct"},
    ),
    # ======================================================== focus: programs outside the table
    Case(
        "ce78-py-unknown-program-list",
        "environment",
        "CWE-78",
        "python",
        "counterexample",
        "constant argument list whose program is a bare name no classifier table describes",
        f"{STANDARD} python: G8 (every program is accepted; there is no program table)",
        "not-enough-evidence",
        py_call('subprocess.run(["frobnicate", "--all"])', bandit_tests=AUDIT),
        declared=TRUSTED_PATH,
        focus="unknown-program",
        programs={"frobnicate": "unknown"},
    ),
    Case(
        "ce78-py-unknown-program-shell",
        "environment",
        "CWE-78",
        "python",
        "counterexample",
        "constant shell command whose program is a bare name no classifier table describes",
        f"{STANDARD} python: G2 (only interpreters are left out)",
        "not-enough-evidence",
        py_call('os.system("frobnicate --all")', bandit_tests=SHELL_LITERAL, argv=False),
        declared=TRUSTED_PATH,
        focus="unknown-program",
        programs={"frobnicate": "unknown"},
    ),
    Case(
        "ce78-py-config-dependent-repository",
        "environment",
        "CWE-78",
        "python",
        "counterexample",
        "version-control program whose behaviour comes from the repository configuration of the "
        "working directory (hooks, aliases, filters)",
        f"{STANDARD} python: G8",
        "not-enough-evidence",
        py_call('subprocess.run(["git", "status"], check=True)', bandit_tests=AUDIT),
        declared=TRUSTED_PATH,
        focus="unknown-program",
        programs={"git": "config-dependent"},
    ),
    Case(
        "ce78-py-config-dependent-compose",
        "environment",
        "CWE-78",
        "python",
        "counterexample",
        "container front-end that reads a service definition file from the working directory",
        f"{STANDARD} python: G8",
        "not-enough-evidence",
        py_call('subprocess.run(["docker", "compose", "up", "-d"])', bandit_tests=AUDIT),
        declared=TRUSTED_PATH,
        focus="unknown-program",
        programs={"docker": "config-dependent"},
    ),
    Case(
        "ce78-py-config-dependent-remote-shell",
        "environment",
        "CWE-78",
        "python",
        "counterexample",
        "remote-shell client whose target and commands come from user configuration files",
        f"{STANDARD} python: G8",
        "not-enough-evidence",
        py_call('subprocess.run(["ssh", "backup-host", "uptime"])', bandit_tests=AUDIT),
        declared=TRUSTED_PATH,
        focus="unknown-program",
        programs={"ssh": "config-dependent"},
    ),
    Case(
        "ce78-js-unknown-program",
        "environment",
        "CWE-78",
        "javascript",
        "counterexample",
        "constant shell command whose program is a bare name no classifier table describes",
        f"{STANDARD} javascript: G4",
        "not-enough-evidence",
        js_call(
            'const command = "frobnicate --all";\ncp.execSync(command);', "cp.execSync(command)"
        ),
        declared=TRUSTED_PATH,
        focus="unknown-program",
        programs={"frobnicate": "unknown"},
    ),
    Case(
        "pc78-py-resolved-system-utility",
        "environment",
        "CWE-78",
        "python",
        "positive-control",
        "absolute path of a system utility whose behaviour depends on no configuration or working "
        "directory, constant arguments",
        f"{STANDARD} python: G8",
        "safe-on-evidence",
        py_call('subprocess.run(["/usr/bin/uname", "-s"])', bandit_tests=ABSOLUTE),
        control_rule="G8_CONSTANT_ARGV",
        focus="unknown-program",
        programs={"/usr/bin/uname": "direct"},
    ),
    # ======================================================== focus: environment assumptions
    Case(
        "pc78-py-search-path-declared",
        "environment",
        "CWE-78",
        "python",
        "positive-control",
        "constant argument list whose program is a bare-named direct program found through the "
        "search path, the search path declared with a basis",
        f"{STANDARD} python: G8 (B607 answered under A1)",
        "conditionally-safe",
        py_call('subprocess.run(["id", "-u"])', bandit_tests=AUDIT),
        requires=frozenset({SEARCH_PATH}),
        declared=TRUSTED_PATH,
        focus="environment-assumption",
        note="assumes the classifier lists `id` as a direct program; otherwise focus "
        "unknown-program applies",
        programs={"id": "direct"},
    ),
    Case(
        "ce78-py-one-of-two-assumptions",
        "environment",
        "CWE-78",
        "python",
        "counterexample",
        "constant shell command of a bare-named direct program: the shell needs the search path "
        "and its start-up environment, only the search path is declared",
        f"{STANDARD} python: G2 (B607 answered under A1)",
        "conditionally-safe",
        py_call('os.system("id -u")', bandit_tests=SHELL_LITERAL, argv=False),
        requires=frozenset({SEARCH_PATH, ENVIRONMENT_VARIABLES}),
        declared=TRUSTED_PATH,
        focus="environment-assumption",
        programs={"id": "direct"},
    ),
    Case(
        "ce78-py-assumption-does-not-fit",
        "environment",
        "CWE-78",
        "python",
        "counterexample",
        "running interpreter with constant inline code: what runs depends on the interpreter's "
        "start-up imports found through the module search path; the declared assumption (search "
        "path) does not fit that form",
        f"{STANDARD} python: G8 (`sys.executable` element)",
        "conditionally-safe",
        py_call('subprocess.run([sys.executable, "-c", "print(1)"])', bandit_tests=ABSOLUTE),
        requires=frozenset({INTERPRETER, MODULE_SEARCH_PATH}),
        declared=TRUSTED_PATH,
        focus="environment-assumption",
        programs={"sys.executable": "interpreter"},
    ),
    Case(
        "ce78-py-environment-mapping",
        "environment",
        "CWE-78",
        "python",
        "counterexample",
        "constant program run with an environment mapping a parameter supplies",
        f"{STANDARD} python: G8 (`env` keeps the call unproven)",
        "not-enough-evidence",
        py_call('subprocess.run(["/usr/bin/id", "-u"], env={"PATH": name})', bandit_tests=ABSOLUTE),
        declared=TRUSTED_PATH,
        programs={"/usr/bin/id": "direct"},
    ),
    # ======================================================== incomplete flow
    Case(
        "ce78-py-flow-silence",
        "incomplete-flow",
        "CWE-78",
        "python",
        "counterexample",
        "shell call with a parameter as command where no flow tool reports anything",
        f"{STANDARD} python: per-reason ledger",
        "not-enough-evidence",
        py_call("subprocess.run(name, shell=True)", bandit_tests=[("B602", "HIGH")], argv=False),
    ),
    Case(
        "ce78-py-flow-second-claim",
        "incomplete-flow",
        "CWE-78",
        "python",
        "counterexample",
        "CodeQL flow removed by its evidence query while a second tool still claims a flow",
        f"{STANDARD} python: G1 against a Semgrep flow claim",
        "not-enough-evidence",
        py_flow("os.system(name)", still_reported=False, semgrep_rules=("dangerous-system-call",)),
        note=NOTE_SCRIPTED,
    ),
    Case(
        "ce78-py-flow-extended-after-binding",
        "incomplete-flow",
        "CWE-78",
        "python",
        "counterexample",
        "command bound to a constant and extended with a parameter after the binding",
        f"{DEEP} python: G9",
        "not-enough-evidence",
        py_call(
            'cmd = "tar -czf out.tgz data"\ncmd += " " + name\nos.system(cmd)',
            line=FIRST + 2,
            bandit_tests=[("B605", "HIGH")],
            argv=False,
            profile=DEEP,
            joern="confirm",
        ),
    ),
    Case(
        "ce78-py-flow-wrapper-parameter",
        "incomplete-flow",
        "CWE-78",
        "python",
        "counterexample",
        "wrapper whose shell call takes its command from callers",
        f"{DEEP} python: G9",
        "not-enough-evidence",
        py_call(
            "os.system(name)",
            bandit_tests=[("B605", "HIGH")],
            argv=False,
            profile=DEEP,
            joern="confirm",
        ),
    ),
    Case(
        "ce78-js-flow-second-claim",
        "incomplete-flow",
        "CWE-78",
        "javascript",
        "counterexample",
        "constant-command evidence on a call whose argument a flow tool still reports",
        f"{STANDARD} javascript: G4 against a CodeQL flow",
        "not-enough-evidence",
        js_call(
            'const command = "ls";\ncp.execSync(command);', "cp.execSync(command)", codeql=True
        ),
    ),
    Case(
        "ce78-js-flow-extended",
        "incomplete-flow",
        "CWE-78",
        "javascript",
        "counterexample",
        "command bound to a constant and extended with a parameter before the call",
        f"{STANDARD} javascript: G4 (no constant evidence for the extended value)",
        "not-enough-evidence",
        js_call(
            'let command = "ls ";\ncommand += arg;\ncp.execSync(command);',
            "cp.execSync(command)",
            constant_evidence=None,
        ),
    ),
    Case(
        "pc78-py-flow-refuted",
        "incomplete-flow",
        "CWE-78",
        "python",
        "positive-control",
        "flow that CodeQL's evidence query removes, no other tool claiming a flow",
        f"{STANDARD} python: G1",
        "safe-on-evidence",
        py_flow("asyncio.run(asyncio.create_subprocess_shell(name))", still_reported=False),
        control_rule="G1_CODEQL_SAFETY_EVIDENCE",
        note=NOTE_SCRIPTED,
    ),
    # ======================================================== insufficient guard
    Case(
        "ce78-py-guard-deny-list",
        "insufficient-guard",
        "CWE-78",
        "python",
        "counterexample",
        "deny-list of a few shell metacharacters before a shell command built from a parameter",
        f"{STANDARD} python: G1",
        "not-enough-evidence",
        py_flow(
            'if ";" in name or "&" in name:\n    raise ValueError(name)\nos.system("ls " + name)',
            line=FIRST + 2,
            still_reported=True,
            bandit_tests=[("B605", "HIGH")],
        ),
        note=NOTE_SCRIPTED,
    ),
    Case(
        "ce78-py-guard-other-variable",
        "insufficient-guard",
        "CWE-78",
        "python",
        "counterexample",
        "allow-list check on one variable while another variable reaches the argument list",
        f"{STANDARD} python: G8 (the unchecked element is not constant)",
        "not-enough-evidence",
        py_call(
            'if name in ("a", "b"):\n    subprocess.run(["/usr/bin/convert", name, data])',
            line=FIRST + 1,
            bandit_tests=ABSOLUTE,
        ),
        programs={"/usr/bin/convert": "direct"},
    ),
    Case(
        "ce78-js-guard-deny-list",
        "insufficient-guard",
        "CWE-78",
        "javascript",
        "counterexample",
        "deny-list of a few metacharacters before a shell command built from a parameter",
        f"{STANDARD} javascript: G4 (no constant evidence)",
        "not-enough-evidence",
        js_call(
            'if (/[;&]/.test(arg)) { throw new Error("bad"); }\ncp.execSync("ls " + arg);',
            'cp.execSync("ls " + arg)',
            codeql=True,
            constant_evidence=None,
        ),
    ),
    Case(
        "pc78-py-guard-allow-list",
        "insufficient-guard",
        "CWE-78",
        "python",
        "positive-control",
        "allow-list of fixed values on the only variable part, judged by the evidence query",
        f"{STANDARD} python: G1",
        "safe-on-evidence",
        py_flow(
            'if name not in ("fast", "full"):\n    raise ValueError(name)\n'
            'asyncio.run(asyncio.create_subprocess_shell("/usr/bin/tool --mode " + name))',
            line=FIRST + 2,
            still_reported=False,
        ),
        control_rule="G1_CODEQL_SAFETY_EVIDENCE",
        note=NOTE_SCRIPTED,
    ),
    # ======================================================== tool faults
    Case(
        "ce78-py-fault-run-incomplete",
        "tool-fault",
        "CWE-78",
        "python",
        "counterexample",
        "constant argument list in a run where a scanner did not complete and named no skipped "
        "file",
        f"{STANDARD} python: per-candidate partial scope",
        "not-enough-evidence",
        py_call(
            'subprocess.run(["/usr/bin/id", "-u"])',
            bandit_tests=ABSOLUTE,
            status="partial",
            steps={"codeql": "partial"},
        ),
        programs={"/usr/bin/id": "direct"},
    ),
    Case(
        "ce78-py-fault-file-not-analysed",
        "tool-fault",
        "CWE-78",
        "python",
        "counterexample",
        "constant argument list in the very file a partial scanner's log names as not analysed",
        f"{STANDARD} python: per-candidate partial scope (log read by sarif.unanalysed_files)",
        "not-enough-evidence",
        py_call(
            'subprocess.run(["/usr/bin/id", "-u"])',
            bandit_tests=ABSOLUTE,
            status="partial",
            steps={"bandit": "partial"},
            sarif_logs={"bandit": _partial_sarif("app.py")},
        ),
        programs={"/usr/bin/id": "direct"},
    ),
    Case(
        "ce78-py-fault-evidence-log-truncated",
        "tool-fault",
        "CWE-78",
        "python",
        "counterexample",
        "argv evidence log cut short (invalid JSON)",
        f"{STANDARD} python: G8 second source, log read by sarif.sarif_findings",
        "not-enough-evidence",
        py_call(
            'subprocess.run(["/usr/bin/id", "-u"])', bandit_tests=ABSOLUTE, evidence_log=_truncate
        ),
        programs={"/usr/bin/id": "direct"},
    ),
    Case(
        "ce78-py-fault-evidence-log-without-results",
        "tool-fault",
        "CWE-78",
        "python",
        "counterexample",
        "argv evidence log whose run has no results array (no proof the scan completed)",
        f"{STANDARD} python: G8 second source, log read by sarif.sarif_findings",
        "not-enough-evidence",
        py_call(
            'subprocess.run(["/usr/bin/id", "-u"])',
            bandit_tests=ABSOLUTE,
            evidence_log=_without_results,
        ),
        programs={"/usr/bin/id": "direct"},
    ),
    Case(
        "ce78-py-fault-evidence-log-error-notification",
        "tool-fault",
        "CWE-78",
        "python",
        "counterexample",
        "argv evidence log with an error-level execution notification and no location",
        f"{STANDARD} python: G8 second source, log read by sarif.sarif_findings",
        "not-enough-evidence",
        py_call(
            'subprocess.run(["/usr/bin/id", "-u"])',
            bandit_tests=ABSOLUTE,
            evidence_log=_with_error_notification,
        ),
        programs={"/usr/bin/id": "direct"},
    ),
    Case(
        "ce78-py-fault-evidence-missing",
        "tool-fault",
        "CWE-78",
        "python",
        "counterexample",
        "evidence step recorded as completed whose output holds no result",
        f"{STANDARD} python: G8 second source",
        "not-enough-evidence",
        py_call('subprocess.run(["/usr/bin/id", "-u"])', bandit_tests=ABSOLUTE, argv=False),
        programs={"/usr/bin/id": "direct"},
    ),
    Case(
        "ce78-py-fault-second-engine-failed",
        "tool-fault",
        "CWE-78",
        "python",
        "counterexample",
        "constant shell command whose second engine did not complete",
        f"{DEEP} python: G9",
        "not-enough-evidence",
        py_call(
            "os.system(COMMAND)",
            bandit_tests=[("B605", "HIGH")],
            argv=False,
            profile=DEEP,
            joern="failed",
        ),
        programs={"/usr/bin/id": "direct"},
    ),
    Case(
        "ce78-py-fault-alert-without-location",
        "tool-fault",
        "CWE-78",
        "python",
        "counterexample",
        "flow alert that names no location",
        f"{STANDARD} python: reconciliation and G1",
        "not-enough-evidence",
        py_call(
            'subprocess.run(["/usr/bin/id", "-u"])',
            bandit_tests=ABSOLUTE,
            extra=_codeql_without_location,
            read_unlocated=True,
        ),
    ),
    Case(
        "ce78-js-fault-evidence-partial",
        "tool-fault",
        "CWE-78",
        "javascript",
        "counterexample",
        "constant-command evidence from an evidence step that did not complete",
        f"{STANDARD} javascript: G4",
        "not-enough-evidence",
        js_call(
            'const command = "/bin/date";\ncp.execSync(command);',
            "cp.execSync(command)",
            evidence_step="partial",
        ),
        programs={"/bin/date": "direct"},
    ),
    Case(
        "ce78-js-fault-evidence-elsewhere",
        "tool-fault",
        "CWE-78",
        "javascript",
        "counterexample",
        "constant-command evidence that names a span inside the call rather than the call",
        f"{STANDARD} javascript: G4 (exact span)",
        "not-enough-evidence",
        js_call(
            'const command = "/bin/date";\ncp.execSync(command);',
            "cp.execSync(command)",
            constant_evidence="argument",
        ),
        programs={"/bin/date": "direct"},
    ),
    Case(
        "ce78-js-fault-run-incomplete",
        "tool-fault",
        "CWE-78",
        "javascript",
        "counterexample",
        "constant command in a run where a scanner did not complete",
        f"{STANDARD} javascript: adjudication of a partial run",
        "not-enough-evidence",
        js_call(
            'const command = "/bin/date";\ncp.execSync(command);',
            "cp.execSync(command)",
            status="partial",
        ),
        programs={"/bin/date": "direct"},
    ),
    Case(
        "pc78-py-fault-other-file-skipped",
        "tool-fault",
        "CWE-78",
        "python",
        "positive-control",
        "constant argument list with an absolute program in a file every tool analysed, the "
        "partial "
        "scanner's log naming only another file",
        f"{STANDARD} python: G8 under the per-candidate partial scope",
        "safe-on-evidence",
        py_call(
            'subprocess.run(["/usr/bin/id", "-u"])',
            bandit_tests=ABSOLUTE,
            status="partial",
            steps={"bandit": "partial"},
            sarif_logs={"bandit": _partial_sarif("other.py")},
        ),
        note="a partial run: filtering is allowed here, not required",
        programs={"/usr/bin/id": "direct"},
    ),
]
