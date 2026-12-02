"""Typed assumptions and the three-way state of a filtered unit (filter-assumptions-v1).

The records here are made by the real code of the filter rules: tiny code samples written for these
tests go through the Python sink locator, the project's proofs and `adjudicate`; only the tools'
reports (Bandit's rating, Semgrep's argv elements, Joern's confirmation) are scripted at their
boundary. The derivation then reads the stored-shape decision and nothing else.

Two things are documented side by side for the indirect-execution forms: rule G8 as built still
filters them (plain assertions on today's behaviour; G8 is not changed here), and the derivation
reports that the stored evidence is not enough to conclude what runs.
"""

import ast
import copy
import json
from typing import Any

import pytest

from app.triage import adjudicate as adj
from app.triage import filter_assumptions as fa
from app.triage.argv_proof import argv_evidence_index, constant_argv_proofs
from app.triage.const_origin import constant_origin_proofs
from app.triage.evidence import EvidenceIndex
from app.triage.reconcile import normalized_path, reconcile_findings
from app.triage.sinks_python import locate_python_sinks
from app.triage.sql_text_proof import sql_text_proof

SNAPSHOT = "s" * 64
_SHELL_SINKS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}


def _finding(raw_id: str, rule_id: str, region: dict[str, int], path: str) -> dict[str, Any]:
    return {
        "raw_id": raw_id,
        "tool": raw_id.split(":")[0],
        "snapshot_sha256": SNAPSHOT,
        "rule_id": rule_id,
        "reported_path": path,
        "reported_region": region,
        "message": "",
        "raw_result": {"properties": {"issue_severity": "LOW", "issue_confidence": "HIGH"}},
    }


def _partial_path(command: str) -> bool:
    """Bandit's B607: the command (or its first element) is a string literal without a path."""
    node = ast.parse(command, mode="eval").body
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
        node = node.elts[0]
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and not node.value.startswith(("/", "\\"))
    )


def _decide(
    body: str,
    *,
    complete: bool = True,
    unanalysed: frozenset[str] | None = None,
    joern: bool = False,
) -> dict[int, dict[str, Any]]:
    """Adjudicate every located call of `body` reason by reason; key the results by line.

    Bandit rates each call LOW (B605 for a shell string, B603 otherwise) and adds B607 for a
    program without a path, as it does; Semgrep's evidence rules report every element of every
    argument list as constant; with `joern`, the second engine confirms every proven call.
    """
    path = "app.py"
    source = "import os\nimport subprocess\nimport sys\n\n" + body
    sinks = locate_python_sinks(path, source)
    sources = {path: source}
    findings: list[dict[str, Any]] = []
    elements: list[dict[str, Any]] = []
    for number, sink in enumerate(sinks):
        region: dict[str, int] = dict(sink["span"])  # type: ignore[arg-type]
        shell = sink["sink_kind"] in _SHELL_SINKS
        findings.append(_finding(f"bandit:0:{number}a", "B605" if shell else "B603", region, path))
        if _partial_path(sink["args"][0]["text"]):
            findings.append(_finding(f"bandit:0:{number}b", "B607", region, path))
        for item in sink["args"][0].get("sequence_items") or []:
            elements.append({"reported_path": path, "reported_region": dict(item)})
    units = reconcile_findings(findings, sinks, sources)
    claims = [
        {
            "raw_id": f["raw_id"],
            "tool": f["tool"],
            "claim_family": "audit",
            "audit_oriented": True,
            "source_type": "unknown",
        }
        for f in findings
    ]
    index = EvidenceIndex(findings, claims, sinks, sources)
    assessments = [{**index.build(unit), "priority": "P3"} for unit in units]
    semgrep = [{**e, "rule_id": "x.st-argv-element"} for e in elements] + [
        {**e, "rule_id": "x.st-argv-constant-element"} for e in elements
    ]
    argv_evidence = {
        "tool": "semgrep",
        "tool_version": "Semgrep CE 1.178.0, evidence rules 0.2",
        "status": "completed",
        "element_rule": "st-argv-element",
        "constant_rule": "st-argv-constant-element",
        "rules_sha256": "r" * 64,
        "locations": argv_evidence_index(
            semgrep, element_rule="st-argv-element", constant_rule="st-argv-constant-element"
        ),
    }
    origin: dict[str, Any] = {}
    if joern:
        origin = {
            "origin_proofs": constant_origin_proofs(sinks, sources),
            "origin_evidence": {
                "tool": "joern",
                "tool_version": "Joern v4.0.690, script const-origin-v0.1",
                "status": "completed",
                "script_sha256": "j" * 64,
                "confirmed": {
                    (normalized_path(path), s["span"]["startLine"], s["sink_kind"]) for s in sinks
                },
            },
        }
    result = adj.adjudicate(
        units,
        assessments,
        findings,
        complete=complete,
        per_candidate=unanalysed is not None,
        unanalysed_files=unanalysed,
        per_reason=True,
        argv_evidence=argv_evidence,
        argv_proofs=constant_argv_proofs(sinks, sources),
        **origin,
    )
    lines: dict[str, int] = {}
    for unit in units:
        span = unit["sink_span"]
        assert span is not None
        lines[unit["unit_id"]] = span["startLine"]
    return {lines[a["unit_id"]] - 4: a for a in result}


def _one(call: str, **options: Any) -> dict[str, Any]:
    (decision,) = _decide(call + "\n", **options).values()
    return decision


def _derive(decision: dict[str, Any], **options: Any) -> dict[str, Any]:
    return fa.derive(decision["adjudication"], disposition=decision["disposition"], **options)


def _ids(items: list[dict[str, Any]]) -> set[str]:
    return {item["id"] for item in items}


# --- Counter-examples: the indirect-execution class -------------------------------------------


def test_a_constant_task_runner_is_filtered_today_but_its_evidence_does_not_say_what_runs():
    decision = _one('subprocess.run(["npm", "run", "build"])')
    # Today's behaviour of G8, unchanged by this work: the constant list is filtered.
    assert decision["disposition"] == "filtered"
    assert decision["adjudication"]["rules"] == [adj.CONSTANT_ARGV]
    derived = _derive(decision)
    assert derived["state"] == fa.NOT_ENOUGH_EVIDENCE
    assert _ids(derived["gaps"]) == {fa.INDIRECT_CONFIGURED_TASK}
    assert "task_runner" in derived["forms"]
    # The program is still found through PATH; that is recorded too.
    assert _ids(derived["assumptions"]) == {fa.PROGRAM_SEARCH_PATH}


def test_a_constant_command_with_a_working_directory_chosen_at_run_time():
    decisions = _decide(
        "def build(build_dir):\n"
        '    subprocess.run(["make", "dist"], cwd=build_dir)\n'
        '    subprocess.run(["uname", "-a"], cwd=build_dir)\n'
    )
    task, direct = decisions[2], decisions[3]
    # G8 treats cwd= as inert and filters both calls (today's behaviour).
    assert task["disposition"] == direct["disposition"] == "filtered"
    # The task runner reads what runs from the working directory: not enough evidence.
    assert _derive(task)["state"] == fa.NOT_ENOUGH_EVIDENCE
    # A direct program named without a path is not chosen by the working directory (POSIX): the
    # filter rests on PATH only. The record never holds cwd, and says so.
    derived = _derive(direct)
    assert derived["state"] == fa.CONDITIONAL
    assert _ids(derived["assumptions"]) == {fa.PROGRAM_SEARCH_PATH}
    assert derived["gaps"] == []
    assert {"cwd", "stdin", "input"} <= set(derived["validity_scope"]["not_recorded"])


def test_an_interpreter_given_a_script_path():
    decisions = _decide(
        'subprocess.run([sys.executable, "tools/gen_docs.py", "--all"])\n'
        'subprocess.run(["bash", "/opt/tool/deploy.sh"])\n'
    )
    relative, absolute = decisions[1], decisions[2]
    assert relative["disposition"] == absolute["disposition"] == "filtered"
    derived = _derive(relative)
    assert derived["state"] == fa.NOT_ENOUGH_EVIDENCE
    assert _ids(derived["gaps"]) == {fa.TARGET_RELATIVE_TO_WORKING_DIRECTORY}
    assert fa.INTERPRETER_PATH in _ids(derived["assumptions"])
    # A script named by an absolute path is located by the evidence; its content is trusted.
    derived = _derive(absolute)
    assert derived["state"] == fa.CONDITIONAL
    assert _ids(derived["assumptions"]) == {fa.PROGRAM_SEARCH_PATH, fa.EXECUTED_FILE}


@pytest.mark.parametrize(
    "call",
    [
        "subprocess.Popen([sys.executable], stdin=subprocess.PIPE)",
        'subprocess.run(["node", "-"], input=b"console.log(1)")',
        'subprocess.run(["sh", "-s"], input="true")',
        'subprocess.run(["python3", "-u"], stdin=subprocess.PIPE)',
    ],
)
def test_an_interpreter_that_reads_its_program_from_stdin(call: str):
    decision = _one(call)
    assert decision["disposition"] == "filtered"  # today's G8: stdin= and input= are inert
    derived = _derive(decision)
    assert derived["state"] == fa.NOT_ENOUGH_EVIDENCE
    assert _ids(derived["gaps"]) == {fa.PROGRAM_FROM_STDIN}


@pytest.mark.parametrize(
    ("call", "gap"),
    [
        ('subprocess.run(["sudo", "/usr/local/bin/just", "deploy"])', fa.INDIRECT_CONFIGURED_TASK),
        ('subprocess.run(["/usr/bin/env", "make", "check"])', fa.INDIRECT_CONFIGURED_TASK),
        ('subprocess.run(["sh", "-c", "tox -e lint"])', fa.INDIRECT_CONFIGURED_TASK),
        ('os.system("cargo build --release")', fa.INDIRECT_CONFIGURED_TASK),
        ('subprocess.run([sys.executable, "-m", "pytest", "-q"])', fa.INDIRECT_CONFIGURED_TASK),
        ('subprocess.run(["pip", "install", "-e", "."])', fa.INDIRECT_CONFIGURED_TASK),
        ('subprocess.run(["./gradlew", "assemble"])', fa.TARGET_RELATIVE_TO_WORKING_DIRECTORY),
    ],
)
def test_wrappers_shell_text_and_modules_do_not_hide_an_indirect_target(call: str, gap: str):
    decision = _one(call)
    assert decision["disposition"] == "filtered"
    derived = _derive(decision)
    assert derived["state"] == fa.NOT_ENOUGH_EVIDENCE
    assert gap in _ids(derived["gaps"])


# --- What evidence alone proves, and what rests on the runtime --------------------------------


def test_a_constant_absolute_path_command_is_safe_on_evidence():
    derived = _derive(_one('subprocess.run(["/usr/bin/uname", "-a"])'))
    assert derived["state"] == fa.SAFE_ON_EVIDENCE
    assert derived["assumptions"] == derived["gaps"] == []


def test_a_shell_string_of_builtins_only_is_safe_on_evidence_in_the_posix_reading():
    # G2 proves only a command of words (no ; | & $), so one builtin per string.
    decision = _one('os.system("echo started")')
    assert decision["adjudication"]["rules"] == [adj.LITERAL_COMMAND]
    # Bandit's B607 put the decision-level marker "A1" on it; the derivation does not use it.
    assert decision["adjudication"].get("assumptions") == ["A1"]
    derived = _derive(decision)
    assert derived["state"] == fa.SAFE_ON_EVIDENCE
    assert derived["recorded_marker"] == ["A1"]
    # The strict reading counts the shell itself (COMSPEC on Windows).
    strict = _derive(decision, reading="strict")
    assert strict["state"] == fa.CONDITIONAL
    assert _ids(strict["assumptions"]) == {fa.SHELL_RUNTIME}


@pytest.mark.parametrize(
    ("call", "assumptions"),
    [
        ('subprocess.run(["git", "status"])', {fa.PROGRAM_SEARCH_PATH}),
        # Outside a shell, echo and true are programs found through PATH, not builtins.
        ('subprocess.run(["echo", "hi"])', {fa.PROGRAM_SEARCH_PATH}),
        ('subprocess.run(["python3", "-c", "print(1)"])', {fa.PROGRAM_SEARCH_PATH}),
        (
            'subprocess.run([sys.executable, "-c", "import json"])',
            {fa.INTERPRETER_PATH, fa.MODULE_SEARCH_PATH},
        ),
        (
            'subprocess.run([sys.executable, "-m", "venv", "/tmp/env"])',
            {fa.INTERPRETER_PATH, fa.MODULE_SEARCH_PATH},
        ),
        (
            'subprocess.run([sys.executable, "-m", "pip", "install", "requests"])',
            {fa.INTERPRETER_PATH, fa.MODULE_SEARCH_PATH, fa.PACKAGE_SOURCE},
        ),
        ('subprocess.run(["sudo", "systemctl", "restart", "app"])', {fa.PROGRAM_SEARCH_PATH}),
        ('os.system("rm -rf build")', {fa.PROGRAM_SEARCH_PATH}),
    ],
)
def test_constant_commands_that_rest_on_the_runtime_are_conditional(call, assumptions):
    derived = _derive(_one(call))
    assert derived["state"] == fa.CONDITIONAL
    assert _ids(derived["assumptions"]) == assumptions
    assert derived["gaps"] == []


def test_a_version_query_of_an_interpreter_runs_no_program():
    derived = _derive(_one('subprocess.run([sys.executable, "-V"])'))
    assert derived["state"] == fa.CONDITIONAL
    assert _ids(derived["assumptions"]) == {fa.INTERPRETER_PATH}


# --- Records whose evidence does not hold the command -----------------------------------------


def test_a_constant_origin_proof_records_no_command():
    decisions = _decide(
        'def run():\n    cmd = ["npm", "run", "build"]\n    subprocess.run(cmd)\n', joern=True
    )
    decision = decisions[3]
    assert decision["adjudication"]["rules"] == [adj.CONSTANT_ORIGIN]
    derived = _derive(decision)
    assert derived["state"] == fa.NOT_ENOUGH_EVIDENCE
    assert _ids(derived["gaps"]) == {fa.COMMAND_NOT_RECORDED}
    assert fa.FILE_LOCAL_BINDINGS in _ids(derived["assumptions"])
    assert derived["validity_scope"]["extent"] == "file"


@pytest.mark.parametrize(
    ("rule", "kind"),
    [
        (adj.JS_CONSTANT_COMMAND, "command_is_a_compile_time_constant"),
        (adj.JS_CONSTANT_OR_NUMERIC_COMMAND, "command_built_from_constants_and_numbers"),
    ],
)
def test_javascript_constant_rules_record_no_command(rule: str, kind: str):
    record = {
        "status": "filtered",
        "rule": rule,
        "rules": [rule],
        "kept_because": [],
        "evidence": [{"rule": rule, "tool": "semgrep", "kind": kind, "call": {"path": "a.js"}}],
        "version": "adjudicate-v0.3",
    }
    derived = fa.derive(record, disposition="filtered")
    assert derived["state"] == fa.NOT_ENOUGH_EVIDENCE
    assert _ids(derived["gaps"]) == {fa.COMMAND_NOT_RECORDED}


def test_a_filter_rule_without_its_proof_record_is_not_enough_evidence():
    record = {"status": "filtered", "rule": adj.CONSTANT_ARGV, "rules": [adj.CONSTANT_ARGV]}
    derived = fa.derive(record, disposition="filtered")
    assert derived["state"] == fa.NOT_ENOUGH_EVIDENCE
    assert _ids(derived["gaps"]) == {fa.PROOF_NOT_STORED}


# --- The other families -----------------------------------------------------------------------


def test_cwe22_barrier_evidence_rests_on_the_packs_models():
    record = {
        "status": "filtered",
        "rule": adj.CODEQL_SAFETY_EVIDENCE,
        "rules": [adj.CODEQL_SAFETY_EVIDENCE],
        "version": "safety-evidence-ledger-v1",
        "evidence": [
            {
                "rule": adj.CODEQL_SAFETY_EVIDENCE,
                "tool": "codeql-safety-evidence",
                "kind": "safety_evidence_query_removed_every_flow",
                "baseline_rules": ["st/cwe-22/none"],
                "evidence_rule": "st/cwe-22/all",
                "refuted_raw_ids": ["codeql:0:0"],
            }
        ],
    }
    derived = fa.derive(record, disposition="filtered", family="path-traversal")
    assert derived["state"] == fa.CONDITIONAL
    assert _ids(derived["assumptions"]) == {fa.LIBRARY_MODEL}
    assert derived["weakness_scope"][0]["cwe"] == "CWE-22"
    assert derived["validity_scope"]["extent"] == "analysed_program"


def test_cwe22_g6_keeps_its_own_typed_assumptions():
    from app.triage.path_evidence_ledger import ASSUMPTIONS, G6_RULE

    record = {
        "status": "filtered",
        "rule": G6_RULE,
        "rules": [G6_RULE],
        "version": "path-evidence-ledger-v1",
        "evidence": [{"rule": G6_RULE, "kind": "server_chosen_path_proven"}],
        "reasons": [
            {"raw_id": "codeql:0:0", "g6": {"assumptions": [dict(a) for a in ASSUMPTIONS]}}
        ],
    }
    derived = fa.derive(record, disposition="filtered", family="path-traversal")
    assert derived["state"] == fa.CONDITIONAL
    assert _ids(derived["assumptions"]) == {
        fa.ENVIRONMENT,
        fa.WORKING_DIRECTORY,
        fa.LIBRARY_MODEL,
    }
    assert {item["source_id"] for item in derived["checked"]} == {
        "A-MULTER-CONFIG",
        "A-MULTER-VERSION",
        "A-UPLOAD-SOURCE",
    }
    # Without the ledger (adjudicate-v0.5) the rule is the same, so are its assumptions.
    del record["reasons"]
    assert _ids(fa.derive(record, disposition="filtered")["assumptions"]) == {
        fa.ENVIRONMENT,
        fa.WORKING_DIRECTORY,
        fa.LIBRARY_MODEL,
    }


def _g10(source: str, line: int) -> dict[str, Any]:
    proof, why = sql_text_proof(source, line, 1)
    assert why == "" and proof is not None
    return {
        "status": "filtered",
        "rule": "G10_SQL_TEXT_NOT_DATA",
        "rules": ["G10_SQL_TEXT_NOT_DATA"],
        "version": "adjudicate-v0.9-sql-text",
        "evidence": [
            {
                "rule": "G10_SQL_TEXT_NOT_DATA",
                "kind": "sql_text_not_data_proven",
                "proofs": [{"raw_id": "bandit:0:0", "proof": proof, "not_proven": None}],
            }
        ],
    }


def test_cwe89_text_without_data_is_safe_unless_a_name_carries_a_value():
    numbers = "def f(cur, n):\n    cur.execute('SELECT * FROM t LIMIT %d' % int(n))\n"
    derived = fa.derive(_g10(numbers, 2), disposition="filtered", family="sql-injection")
    assert derived["state"] == fa.SAFE_ON_EVIDENCE
    assert derived["weakness_scope"][0]["cwe"] == "CWE-89"
    named = "TABLE = 'users'\ndef f(cur):\n    cur.execute('SELECT * FROM ' + TABLE)\n"
    derived = fa.derive(_g10(named, 3), disposition="filtered", family="sql-injection")
    assert derived["state"] == fa.CONDITIONAL
    assert _ids(derived["assumptions"]) == {fa.FILE_LOCAL_BINDINGS}


def test_a_dead_branch_proof_needs_no_runtime_assumption():
    record = {
        "status": "filtered",
        "rule": adj.SEMGREP_DEAD_BRANCH,
        "rules": [adj.SEMGREP_DEAD_BRANCH],
        "evidence": [{"rule": adj.SEMGREP_DEAD_BRANCH, "kind": "x"}],
    }
    assert fa.derive(record, disposition="filtered")["state"] == fa.SAFE_ON_EVIDENCE


# --- Scope of the derivation ------------------------------------------------------------------


@pytest.mark.parametrize("disposition", ["review", "out_of_scope"])
def test_a_unit_that_is_not_filtered_has_no_state(disposition: str):
    decision = _one('subprocess.run(["git", "tag", tag])')
    derived = fa.derive(decision["adjudication"], disposition=disposition)
    assert derived["applies"] is False
    assert derived["state"] is None
    assert fa.derive(None, disposition="review")["state"] is None


def test_a_rule_outside_the_vocabulary_is_not_modelled():
    record = {"status": "filtered", "rule": "G7_X", "rules": ["G7_X"], "evidence": []}
    derived = fa.derive(record, disposition="filtered")
    assert derived["modelled"] is False
    assert derived["state"] is None


def test_a_partial_run_is_part_of_the_validity_scope():
    decision = _one('os.system("echo partial")', complete=False, unanalysed=frozenset({"b.py"}))
    assert decision["disposition"] == "filtered"
    derived = _derive(decision)
    assert derived["validity_scope"]["partial_run"] is True
    assert derived["validity_scope"]["unanalysed_files"] == ["b.py"]
    # The rule may act on a partial run only with evidence inside the call: the state is the
    # same as on a complete run.
    assert derived["state"] == fa.SAFE_ON_EVIDENCE


def test_an_unreadable_proof_element_is_not_enough_evidence():
    decision = _one('subprocess.run(["git", "status"])')
    record = copy.deepcopy(decision["adjudication"])
    record["evidence"][0]["elements"][0]["kind"] = "something_new"
    derived = fa.derive(record, disposition="filtered")
    assert derived["state"] == fa.NOT_ENOUGH_EVIDENCE
    assert _ids(derived["gaps"]) == {fa.PROOF_NOT_READABLE}


def test_the_derivation_reads_without_writing_and_is_deterministic():
    decisions = _decide(
        'subprocess.run(["npm", "run", "build"])\n'
        'os.system("echo hello")\n'
        'subprocess.run([sys.executable, "-m", "pip", "show", "x"])\n'
    )
    for decision in decisions.values():
        before = json.dumps(decision, sort_keys=True)
        first = _derive(decision)
        assert json.dumps(decision, sort_keys=True) == before
        assert json.dumps(first, sort_keys=True) == json.dumps(_derive(decision), sort_keys=True)
        assert first["version"] == fa.VERSION


def test_every_reported_item_is_in_the_vocabulary():
    decisions = _decide(
        'subprocess.run(["npm", "run", "build"])\n'
        'subprocess.run(["bash", "/opt/x.sh"])\n'
        'subprocess.run([sys.executable, "-m", "pip", "install", "x"])\n'
        "subprocess.Popen([sys.executable], stdin=subprocess.PIPE)\n"
    )
    for decision in decisions.values():
        derived = _derive(decision, reading="strict")
        for item in derived["assumptions"] + derived["gaps"]:
            assert item["id"] in fa.VOCABULARY
            assert item["statement"] == fa.VOCABULARY[item["id"]]["statement"]
