"""Evidence providers: one interface, one provider per family and language.

Synthetic fixtures only. The CWE-78 Python records are made by the product's own call locator
and argv proof on a few lines of source written here, so the provider reads real proof records.
"""

from typing import Any

import pytest

from app.triage import evidence_providers as ep
from app.triage import safety_policy as sp
from app.triage.argv_proof import constant_argv_proof
from app.triage.sinks_python import locate_python_sinks

G1 = "G1_CODEQL_SAFETY_EVIDENCE"
G6 = "G6_JS_SERVER_CHOSEN_PATH"
G8 = "G8_CONSTANT_ARGV"
G10 = "G10_SQL_TEXT_NOT_DATA"
HEADER = "import subprocess\nimport sys\n\n\ndef run(workdir, data, stream):\n    "
STEPS = {"semgrep-evidence": "completed", "sink-locator": "completed"}
PATH = {"program_search_path": "the service definition sets a fixed PATH"}
INHERITED = {
    "working_directory_inherited": "the unit file sets WorkingDirectory",
    "standard_input_inherited": "the service runs with standard input closed",
}
# Both channels established, so that a test can look at one thing at a time.
FIXED = 'cwd="/srv/data", stdin=subprocess.DEVNULL'


def filtered(rule: str, *evidence: dict[str, Any], **record: Any) -> dict[str, Any]:
    return {
        "unit_id": "u1",
        "disposition": "filtered",
        "adjudication": {
            "status": "filtered",
            "rule": rule,
            "rules": [rule],
            "evidence": list(evidence),
            **record,
        },
    }


def g8(call: str) -> tuple[dict[str, Any], ep.EvidenceContext]:
    """A unit rule G8 filtered: `call` proven by the product's own argv proof."""
    source = HEADER + call + "\n"
    sink = next(s for s in locate_python_sinks("app.py", source) if s["span"]["startLine"] == 6)
    proof, why = constant_argv_proof(sink, source)
    assert proof is not None, why
    unit = {"unit_id": "u1", "path": "app.py", "sink_span": sink["span"]}
    context = ep.EvidenceContext(unit=unit, read_text={"app.py": source}.get)
    return filtered(G8, {"rule": G8, "tool": "security-triage", **proof}), context


def decide_g8(call: str, mode: str = sp.CAUTIOUS, **options: Any) -> sp.PolicyDecision:
    assessment, context = g8(call)
    derived = ep.COMMAND_INJECTION_PYTHON.derive(
        assessment, steps=STEPS, file_analysed=None, context=context
    )
    return sp.decide(derived, mode=mode, **options)


def ids(decision: sp.PolicyDecision) -> list[str]:
    return [a["id"] for a in decision.assumptions]


@pytest.mark.parametrize("mode", sp.MODES)
def test_a_family_without_a_provider_keeps_every_filtered_unit(mode):
    for family, language in (("ssrf", "python"), ("cross-site-scripting", "javascript")):
        provider = ep.provider_for(family, language)
        assert provider.name == "not-enough-evidence-v1"
        derived = provider.derive(
            filtered("G_X"), steps={"codeql": "completed"}, file_analysed=None
        )
        assert derived.state == sp.NOT_ENOUGH_EVIDENCE and derived.gaps == (ep.NO_PROVIDER_GAP,)
        decision = sp.decide(derived, mode=mode)
        assert (decision.decision, decision.code) == (sp.KEPT, sp.INSUFFICIENT)


def test_every_filtering_family_has_a_provider_of_its_own():
    names = {
        cell: ep.provider_for(*cell).name
        for cell in (
            ("command-injection", "python"),
            ("command-injection", "javascript"),
            ("path-traversal", "python"),
            ("path-traversal", "javascript"),
            ("path-traversal-js", "javascript"),
            ("sql-injection", "python"),
        )
    }
    assert names == {
        ("command-injection", "python"): "command-evidence-py-v3",
        ("command-injection", "javascript"): "recorded-assumptions-v1",
        ("path-traversal", "python"): "path-evidence-py-v2",
        ("path-traversal", "javascript"): "path-evidence-js-v2",
        ("path-traversal-js", "javascript"): "path-evidence-js-v2",
        ("sql-injection", "python"): "sql-evidence-py-v1",
    }


def test_a_registered_provider_serves_its_cell_only():
    def derive_view(adjudication: Any, *, disposition: str, family: str) -> dict[str, Any]:
        assert (disposition, family) == ("filtered", "command-injection")
        return {
            "modelled": True,
            "state": "safe_on_evidence",
            "rules": adjudication["rules"],
            "program_classified": True,
            "command_recorded": True,
            "forms": [],
        }

    provider = ep.ViewProvider("test-view", "command-injection", derive_view)
    ep.register("command-injection", "python", provider)
    try:
        assert ep.provider_for("command-injection", "python") is provider
        assert ep.provider_for("path-traversal", "python") is ep.PATH_TRAVERSAL_PYTHON
        derived = provider.derive(filtered("G_X"), steps={}, file_analysed=None)
        assert sp.decide(derived, mode=sp.CAUTIOUS).code == sp.SAFE
    finally:
        ep.unregister("command-injection", "python")
    assert ep.provider_for("command-injection", "python") is ep.COMMAND_INJECTION_PYTHON
    ep.register("ssrf", "python", provider)
    ep.unregister("ssrf", "python")
    assert ep.provider_for("ssrf", "python").name == "not-enough-evidence-v1"


def test_a_view_provider_credits_only_the_conditions_it_is_given():
    def derive_view(adjudication: Any, *, disposition: str, family: str) -> dict[str, Any]:
        return {
            "modelled": True,
            "state": "conditional",
            "rules": ["G2_LITERAL_COMMAND"],
            "assumptions": [{"id": "program_search_path"}],
            "program_classified": True,
            "forms": [],
        }

    plain = ep.ViewProvider("v", "command-injection", derive_view)
    derived = plain.derive(filtered("G2_LITERAL_COMMAND"), steps={}, file_analysed=None)
    assert sp.decide(derived, mode=sp.TRUSTED_ENVIRONMENT, declared=PATH).code == (
        sp.CONDITION_NOT_MET
    )
    checked = ep.ViewProvider(
        "v", "command-injection", derive_view, conditions=lambda view: {"program_search_path": True}
    )
    derived = checked.derive(filtered("G2_LITERAL_COMMAND"), steps={}, file_analysed=None)
    assert sp.decide(derived, mode=sp.TRUSTED_ENVIRONMENT, declared=PATH).code == (
        sp.CONDITIONAL_FILTERED
    )


def test_the_stub_provider_is_the_stub_derivation():
    derived = ep.StubProvider().derive(
        filtered("G_X"), steps={"x": "completed"}, file_analysed=True
    )
    assert derived.modelled is False and derived.steps == {"x": "completed"}
    assert ep.StubProvider().name == sp.STUB_DERIVATION


# ------------------------------------------------------------------------- CWE-78 Python


@pytest.mark.parametrize("mode", sp.MODES)
def test_a_direct_absolute_program_with_every_channel_proven_is_safe_on_evidence(mode):
    decision = decide_g8(f'subprocess.run(["/usr/bin/id", "-u"], {FIXED})', mode)
    assert (decision.decision, decision.code) == (sp.FILTERED, sp.SAFE)
    proof = decision.proofs[0]
    assert proof["id"] == "argv-inputs-v2" and proof["path"] == "app.py"
    # Every proven value is traceable to its line.
    assert proof["channels"]["cwd"] == {
        "state": "proven",
        "text": '"/srv/data"',
        "path": "app.py",
        "line": 6,
    }
    assert proof["channels"]["stdin"]["state"] == "proven"
    assert proof["channels"]["input"]["state"] == "not_passed"


def test_a_channel_that_is_not_passed_is_inherited_and_is_not_a_proven_value():
    """An absolute direct program does not by itself make the call safe on evidence."""
    call = 'subprocess.run(["/usr/bin/id", "-u"])'
    cautious = decide_g8(call)
    assert (cautious.decision, cautious.code) == (sp.KEPT, sp.CONDITIONAL_KEPT)
    assert ids(cautious) == ["working_directory_inherited", "standard_input_inherited"]
    channels = cautious.proofs[0]["channels"]
    assert {name: channel["state"] for name, channel in channels.items()} == {
        "cwd": "not_passed",
        "stdin": "not_passed",
        "input": "not_passed",
    }
    assert "not a proven value" in channels["cwd"]["consequence"]
    # Filtered in the trusted mode only when BOTH inherited channels are declared with a basis,
    # and then as a conditional decision, never as safe on evidence.
    one = {"working_directory_inherited": INHERITED["working_directory_inherited"]}
    partly = decide_g8(call, sp.TRUSTED_ENVIRONMENT, declared=one)
    assert (partly.decision, partly.code) == (sp.KEPT, sp.NOT_DECLARED)
    trusted = decide_g8(call, sp.TRUSTED_ENVIRONMENT, declared=INHERITED)
    assert (trusted.decision, trusted.code) == (sp.FILTERED, sp.CONDITIONAL_FILTERED)
    assert trusted.state == sp.CONDITIONAL
    assert sp.CONDITIONAL_FILTERED not in sp.FILTERED_ON_EVIDENCE_CODES


@pytest.mark.parametrize(
    ("keyword", "name", "state"),
    [
        ("cwd=workdir", "cwd", "unknown"),
        ("stdin=stream", "stdin", "unknown"),
        ("input=data", "input", "unknown"),
        ("stdin=subprocess.PIPE", "stdin", "unknown"),
        ('cwd="/srv/data"', "cwd", "proven"),
        ("stdin=subprocess.DEVNULL", "stdin", "proven"),
        ('input=b"fixed"', "input", "proven"),
    ],
)
def test_each_channel_is_not_passed_unknown_or_proven(keyword, name, state):
    decision = decide_g8(f'subprocess.run(["/usr/bin/id", "-u"], {keyword})')
    channel = decision.proofs[0]["channels"][name]
    assert channel["state"] == state and channel["line"] == 6
    if state == "unknown":
        # Passed but not determined: not enough evidence, in both modes.
        assert decision.code == sp.INPUTS_NOT_RECORDED
    else:
        # The other channel is still inherited: conditional, the proven one needs no assumption.
        assert decision.code == sp.CONDITIONAL_KEPT
        inherited = "working_directory_inherited" if name == "cwd" else "standard_input_inherited"
        assert inherited not in ids(decision)


def test_a_call_that_cannot_be_read_again_establishes_no_channel():
    assessment, context = g8('subprocess.run(["/usr/bin/id", "-u"])')
    provider = ep.COMMAND_INJECTION_PYTHON

    def code(given: ep.EvidenceContext | None) -> tuple[str, Any]:
        derived = provider.derive(assessment, steps=STEPS, file_analysed=None, context=given)
        return sp.decide(derived, mode=sp.CAUTIOUS).code, derived.proofs[0].get("not_read")

    assert code(None) == (sp.INPUTS_NOT_RECORDED, "source_not_available")
    assert code(ep.EvidenceContext(unit=context.unit)) == (
        sp.INPUTS_NOT_RECORDED,
        "source_not_available",
    )
    assert code(ep.EvidenceContext(unit=context.unit, read_text=lambda path: None)) == (
        sp.INPUTS_NOT_RECORDED,
        "source_not_available",
    )
    other = HEADER + 'subprocess.run(["/usr/bin/id", "-u"], cwd=workdir)\n'
    assert code(ep.EvidenceContext(unit=context.unit, read_text=lambda path: other)) == (
        sp.INPUTS_NOT_RECORDED,
        "source_differs_from_the_proof",
    )
    without = filtered(G8, {"rule": G8, "tool": "semgrep"})
    derived = provider.derive(without, steps=STEPS, file_analysed=None, context=context)
    assert derived.proofs[0]["not_read"] == "proof_not_stored"
    assert sp.decide(derived, mode=sp.CAUTIOUS).code == sp.NO_STORED_PROOF


def test_a_bare_direct_program_also_rests_on_the_search_path():
    call = f'subprocess.run(["id", "-u"], {FIXED})'
    cautious = decide_g8(call)
    assert (cautious.decision, cautious.code) == (sp.KEPT, sp.CONDITIONAL_KEPT)
    assert ids(cautious) == ["program_search_path"]
    trusted = decide_g8(call, sp.TRUSTED_ENVIRONMENT, declared=PATH)
    assert (trusted.decision, trusted.code) == (sp.FILTERED, sp.CONDITIONAL_FILTERED)
    assert trusted.assumptions[0]["basis"] == PATH["program_search_path"]
    other = decide_g8(call, sp.TRUSTED_ENVIRONMENT, declared={"interpreter_path": "x"})
    assert (other.decision, other.code) == (sp.KEPT, sp.NOT_DECLARED)
    # With the channels inherited, a trusted PATH alone is not enough.
    inherited = decide_g8('subprocess.run(["id", "-u"])', sp.TRUSTED_ENVIRONMENT, declared=PATH)
    assert (inherited.decision, inherited.code) == (sp.KEPT, sp.NOT_DECLARED)


@pytest.mark.parametrize("mode", sp.MODES)
@pytest.mark.parametrize(
    ("call", "code"),
    [
        # A program no table names is never a direct PATH program by default.
        ('subprocess.run(["frobnicate", "--now"])', sp.PROGRAM_NOT_CLASSIFIED),
        ('subprocess.run(["/opt/tool/bin/frobnicate"])', sp.PROGRAM_NOT_CLASSIFIED),
        ('subprocess.run(["git", "status"])', sp.PROGRAM_NOT_CLASSIFIED),
        # A tool a table reads for other subcommands, given one the table does not read.
        ('subprocess.run(["docker", "ps"])', sp.PROGRAM_NOT_CLASSIFIED),
        # Left out of the direct table by its criterion: an option names a program to run.
        ('subprocess.run(["/usr/bin/sort", "-u", "names.txt"])', sp.PROGRAM_NOT_CLASSIFIED),
        # Forms of execution no assumption covers, whatever the cell declares.
        ('subprocess.run(["make", "all"])', sp.FORM_NOT_COVERED),
        ('subprocess.run(["npm", "run", "build"])', sp.FORM_NOT_COVERED),
        ('subprocess.run(["./scripts/deploy.sh"])', sp.FORM_NOT_COVERED),
        ('subprocess.run(["python3", "tools/build.py"])', sp.FORM_NOT_COVERED),
        ('subprocess.run(["python3", "-"])', sp.FORM_NOT_COVERED),
        ('subprocess.run([sys.executable, "-m", "tasks.build"])', sp.FORM_NOT_COVERED),
        ('subprocess.run(["env", "MODE=x", "./run.sh"])', sp.FORM_NOT_COVERED),
    ],
)
def test_what_the_command_does_not_fix_is_not_enough_evidence_in_both_modes(mode, call, code):
    declared = {**PATH, **INHERITED, "interpreter_path": "x", "module_search_path": "x"}
    decision = decide_g8(call, mode, declared=declared)
    assert (decision.decision, decision.code) == (sp.KEPT, code)
    assert decision.state == sp.NOT_ENOUGH_EVIDENCE


def test_an_interpreter_with_inline_code_rests_on_its_start_up_imports():
    decision = decide_g8(f'subprocess.run([sys.executable, "-c", "print(1)"], {FIXED})')
    assert decision.code == sp.CONDITIONAL_KEPT
    assert ids(decision) == ["interpreter_path", "module_search_path"]
    version = decide_g8(f'subprocess.run(["npm", "--version"], {FIXED})')
    assert ids(version) == ["program_search_path"]


def test_a_flow_refuted_by_the_evidence_query_rests_on_the_packs_model():
    record = filtered(G1, {"rule": G1, "tool": "codeql-safety-evidence", "evidence_rule": "e"})
    derived = ep.COMMAND_INJECTION_PYTHON.derive(
        record, steps={"codeql-evidence": "completed"}, file_analysed=None
    )
    assert derived.program_classified is None and derived.unrecorded_inputs == ()
    assert [(a.id, a.category) for a in derived.assumptions] == [("library_model", "model")]
    # Blocking, the default: kept. Recorded, when a cell declares it: filtered, CONDITIONAL.
    assert sp.decide(derived, mode=sp.CAUTIOUS).code == sp.CONDITIONAL_KEPT
    recorded = sp.decide(derived, mode=sp.CAUTIOUS, analysis_assumptions=sp.RECORDED)
    assert (recorded.decision, recorded.code) == (sp.FILTERED, sp.RECORDED_CONDITIONS)
    assert recorded.state == sp.CONDITIONAL


G2 = "G2_LITERAL_COMMAND"


def g2(call: str) -> tuple[dict[str, Any], ep.EvidenceContext]:
    """A unit rule G2 filtered: the shell text of `call` proven a literal by the product."""
    from app.triage import evidence
    from app.triage.source import SourceLines

    source = "import os\nimport subprocess\n\n\ndef run():\n    " + call + "\n"
    sink = next(s for s in locate_python_sinks("app.py", source) if s["span"]["startLine"] == 6)
    proof = evidence._literal_proof(sink, source, SourceLines())
    assert proof is not None
    unit = {"unit_id": "u1", "path": "app.py", "sink_span": sink["span"]}
    stored = [
        {"rule": G2, "tool": "security-triage", **proof},
        {"rule": G2, "tool": "bandit", "kind": "literal_command_rating"},
    ]
    return filtered(G2, *stored), ep.EvidenceContext(unit=unit, read_text={"app.py": source}.get)


def decide_g2(call: str, mode: str = sp.CAUTIOUS, **options: Any) -> sp.PolicyDecision:
    assessment, context = g2(call)
    derived = ep.COMMAND_INJECTION_PYTHON.derive(
        assessment, steps=STEPS, file_analysed=None, context=context
    )
    return sp.decide(derived, mode=mode, **options)


@pytest.mark.parametrize("call", ['os.system("id")', 'subprocess.run("id", shell=True)'])
def test_a_shell_text_decision_names_the_working_directory_and_input_it_inherits(call):
    """Backup-study observation: rule G2's proof records no `cwd` or `stdin`.

    The call it accepts passes neither, so both are inherited; the decision now says so, with
    the line, and in the cautious mode a unit that was safe on evidence is kept as conditional.
    More conditions can only keep more units.
    """
    decision = decide_g2(call)
    assert (decision.decision, decision.code) == (sp.KEPT, sp.CONDITIONAL_KEPT)
    assert {"working_directory_inherited", "standard_input_inherited"} <= set(ids(decision))
    proof = decision.proofs[0]
    assert proof["id"] == "argv-inputs-v2" and proof["path"] == "app.py"
    assert {name: channel["state"] for name, channel in proof["channels"].items()} == {
        "cwd": "not_passed",
        "stdin": "not_passed",
        "input": "not_passed",
    }
    # Declared with a basis in the trusted mode, it is filtered again, as a conditional decision;
    # one condition left undeclared keeps it.
    declared = {**INHERITED, **PATH, "shell_runtime": "the service runs /bin/sh"}
    trusted = decide_g2(call, sp.TRUSTED_ENVIRONMENT, declared=declared)
    assert (trusted.decision, trusted.code) == (sp.FILTERED, sp.CONDITIONAL_FILTERED)
    assert trusted.state == sp.CONDITIONAL
    missing = {k: v for k, v in declared.items() if k != "standard_input_inherited"}
    partly = decide_g2(call, sp.TRUSTED_ENVIRONMENT, declared=missing)
    assert (partly.decision, partly.code) == (sp.KEPT, sp.NOT_DECLARED)


def test_a_shell_text_decision_whose_call_cannot_be_read_again_is_kept():
    assessment, context = g2('os.system("id")')
    provider = ep.COMMAND_INJECTION_PYTHON
    for given in (None, ep.EvidenceContext(unit=context.unit)):
        derived = provider.derive(assessment, steps=STEPS, file_analysed=None, context=given)
        assert sp.decide(derived, mode=sp.CAUTIOUS).code == sp.INPUTS_NOT_RECORDED
    other = "import os\nimport subprocess\n\n\ndef run():\n    os.system('id; ls')\n"
    derived = provider.derive(
        assessment,
        steps=STEPS,
        file_analysed=None,
        context=ep.EvidenceContext(unit=context.unit, read_text=lambda path: other),
    )
    assert derived.proofs[0]["not_read"] == "source_differs_from_the_proof"
    assert sp.decide(derived, mode=sp.CAUTIOUS).decision == sp.KEPT


# ------------------------------------------------------------------------- other families


@pytest.mark.parametrize("mode", sp.MODES)
def test_a_javascript_command_proof_stores_no_command(mode):
    for rule in ("G4_JS_CONSTANT_COMMAND", "G5_JS_CONSTANT_OR_NUMERIC_COMMAND"):
        record = filtered(rule, {"rule": rule, "call": {"path": "a.js", "startLine": 3}})
        derived = ep.provider_for("command-injection", "javascript").derive(
            record, steps={"semgrep-evidence": "completed"}, file_analysed=None
        )
        decision = sp.decide(derived, mode=mode, analysis_assumptions=sp.RECORDED)
        assert (decision.decision, decision.code) == (sp.KEPT, sp.COMMAND_NOT_RECORDED)


PATH_HEADER = "import os\nfrom pathlib import Path\n\nBASE = '/srv/files'\nROOT = 'files'\n\n\n"


def path_decision(body: str, **options: Any) -> sp.PolicyDecision:
    """Rule G1 of the Python path member on the sink at the last line of `body`."""
    source = (
        PATH_HEADER + "def read(name):\n" + "".join(f"    {line}\n" for line in body.split("\n"))
    )
    line = source.count("\n")
    unit = {"unit_id": "u1", "path": "app.py", "sink_span": {"startLine": line, "endLine": line}}
    record = filtered(G1, {"rule": G1, "tool": "codeql-safety-evidence", "evidence_rule": "e"})
    derived = ep.PATH_TRAVERSAL_PYTHON.derive(
        record,
        steps={"codeql": "completed"},
        file_analysed=None,
        context=ep.EvidenceContext(unit=unit, read_text={"app.py": source}.get),
    )
    return sp.decide(derived, **options)


GUARD = "if not p.startswith({root} + os.sep):\n    raise ValueError\nreturn open(p).read()"


def test_the_path_record_says_which_normalisation_and_which_root_were_read():
    resolved = path_decision(
        "p = os.path.realpath(os.path.join(BASE, name))\n" + GUARD.format(root="BASE"),
        mode=sp.CAUTIOUS,
    )
    proof = resolved.proofs[0]
    assert proof["id"] == "path-normalisation-v1"
    assert proof["normalisation"] == {
        "state": "link_resolving",
        "path": "app.py",
        "line": 9,
        "names": ["p"],
    }
    assert proof["root"] == {"state": "absolute", "path": "app.py", "line": 4, "text": "/srv/files"}
    # No runtime assumption is left; the pack's model stays, blocking by default.
    assert ids(resolved) == ["library_model"]
    assert resolved.code == sp.CONDITIONAL_KEPT
    recorded = path_decision(
        "p = os.path.realpath(os.path.join(BASE, name))\n" + GUARD.format(root="BASE"),
        mode=sp.CAUTIOUS,
        analysis_assumptions=sp.RECORDED,
    )
    assert (recorded.decision, recorded.code) == (sp.FILTERED, sp.RECORDED_CONDITIONS)


def test_a_lexical_normalisation_keeps_the_assumption_about_links():
    body = "p = os.path.abspath(os.path.join(BASE, name))\n" + GUARD.format(root="BASE")
    lexical = path_decision(body, mode=sp.CAUTIOUS, analysis_assumptions=sp.RECORDED)
    assert lexical.proofs[0]["normalisation"]["state"] == "lexical"
    assert (lexical.decision, lexical.code) == (sp.KEPT, sp.CONDITIONAL_KEPT)
    assert ids(lexical) == ["library_model", "filesystem_links_trusted"]
    links = {"filesystem_links_trusted": "the base directory is writable by the service only"}
    trusted = path_decision(
        body, mode=sp.TRUSTED_ENVIRONMENT, declared=links, analysis_assumptions=sp.RECORDED
    )
    assert (trusted.decision, trusted.code) == (sp.FILTERED, sp.CONDITIONAL_FILTERED)
    blocked = path_decision(body, mode=sp.TRUSTED_ENVIRONMENT, declared=links)
    assert (blocked.decision, blocked.code) == (sp.KEPT, sp.NOT_DECLARED)


def test_a_relative_root_keeps_the_assumption_about_the_working_directory():
    body = "p = os.path.realpath(os.path.join(ROOT, name))\n" + GUARD.format(root="ROOT")
    relative = path_decision(body, mode=sp.CAUTIOUS, analysis_assumptions=sp.RECORDED)
    assert relative.proofs[0]["root"]["state"] == "relative"
    assert ids(relative) == ["library_model", "working_directory_trusted"]


@pytest.mark.parametrize(
    "body",
    [
        # The value at the sink is not the one that was normalised.
        "p = os.path.realpath(os.path.join(BASE, name))\nreturn open(name).read()",
        # Bound twice: which binding reaches the sink is not read.
        "p = os.path.realpath(name)\np = name\nreturn open(p).read()",
        # A normalisation this reader does not know.
        "p = canonical(name)\nreturn open(p).read()",
    ],
)
def test_what_the_reader_does_not_recognise_is_unknown_and_discharges_nothing(body):
    decision = path_decision(body, mode=sp.CAUTIOUS, analysis_assumptions=sp.RECORDED)
    assert decision.proofs[0]["normalisation"]["state"] == "unknown"
    assert ids(decision) == [
        "library_model",
        "filesystem_links_trusted",
        "working_directory_trusted",
    ]
    assert decision.code == sp.CONDITIONAL_KEPT


def test_a_path_decision_without_its_source_keeps_both_assumptions():
    record = filtered(G1, {"rule": G1, "tool": "codeql-safety-evidence", "evidence_rule": "e"})
    provider = ep.provider_for("path-traversal", "python")
    derived = provider.derive(record, steps={"codeql": "completed"}, file_analysed=None)
    assert derived.proofs[0]["not_read"] == "source_not_available"
    assert [(a.id, a.category, a.condition_met) for a in derived.assumptions] == [
        ("library_model", "model", None),
        ("filesystem_links_trusted", "runtime", True),
        ("working_directory_trusted", "runtime", True),
    ]
    # A unit the rules kept gets no assumption.
    kept = {"unit_id": "u", "disposition": "review", "adjudication": {"status": "kept"}}
    assert provider.derive(kept, steps={}, file_analysed=None).assumptions == ()


def upload_decision(config: str | None, **options: Any) -> sp.PolicyDecision:
    files = None if config is None else {"app.js": f"const upload = multer({config});\n"}
    context = ep.EvidenceContext(
        unit={"path": "app.js"}, read_all=(lambda: files) if files else None
    )
    derived = ep.provider_for("path-traversal", "javascript").derive(
        filtered(G6), steps={"codeql-evidence": "completed"}, file_analysed=None, context=context
    )
    return sp.decide(derived, analysis_assumptions=sp.RECORDED, **options)


def runtime(decision: sp.PolicyDecision) -> list[str]:
    return sorted(a["id"] for a in decision.assumptions if a["category"] == "runtime")


def test_a_server_chosen_path_carries_what_its_destination_does_not_discharge():
    unread = upload_decision(None, mode=sp.CAUTIOUS)
    assert runtime(unread) == ["environment_trusted", "working_directory_trusted"]
    assert unread.code == sp.CONDITIONAL_KEPT
    # A destination under the module's own directory: nothing of the runtime is left.
    absolute = upload_decision('{ dest: path.join(__dirname, "uploads") }', mode=sp.CAUTIOUS)
    assert runtime(absolute) == []
    assert (absolute.decision, absolute.code) == (sp.FILTERED, sp.RECORDED_CONDITIONS)
    assert absolute.proofs[0]["destinations"][0]["origin"] == "module directory"
    # A relative destination resolves against the working directory.
    relative = upload_decision('{ dest: "uploads/" }', mode=sp.CAUTIOUS)
    assert runtime(relative) == ["working_directory_trusted"]
    assert relative.code == sp.CONDITIONAL_KEPT
    declared = {"working_directory_trusted": "the unit file sets WorkingDirectory"}
    trusted = upload_decision(
        '{ dest: "uploads/" }', mode=sp.TRUSTED_ENVIRONMENT, declared=declared
    )
    assert (trusted.decision, trusted.code) == (sp.FILTERED, sp.CONDITIONAL_FILTERED)
    # A destination read from the environment, or one this reader cannot read, discharges nothing.
    for config in ("{ dest: process.env.UPLOADS }", "{ dest: makeFolder() }", "{ storage }"):
        assert runtime(upload_decision(config, mode=sp.CAUTIOUS)) == [
            "environment_trusted",
            "working_directory_trusted",
        ]


def test_an_sql_text_proof_rests_on_the_bindings_of_its_file():
    proof = {"id": "sql-value-proof-v2", "names": {"TABLE": 3}}
    record = filtered(G10, {"rule": G10, "proofs": [{"raw_id": "bandit:0:0", "proof": proof}]})
    derived = ep.provider_for("sql-injection", "python").derive(
        record, steps={"codeql-evidence": "completed"}, file_analysed=None
    )
    assert [(a.id, a.category) for a in derived.assumptions] == [
        ("file_local_bindings", "evidence")
    ]
    assert sp.decide(derived, mode=sp.CAUTIOUS).code == sp.CONDITIONAL_KEPT
    recorded = sp.decide(derived, mode=sp.CAUTIOUS, analysis_assumptions=sp.RECORDED)
    assert recorded.code == sp.RECORDED_CONDITIONS


def test_a_kept_sql_unit_whose_values_come_from_the_environment_is_shown_as_conditional():
    source = (
        'import os\n\n\ndef q(cur, name):\n    cur.execute("SELECT * FROM %s" % os.environ["T"])\n'
    )
    kept = {"unit_id": "u", "disposition": "review", "adjudication": {"status": "kept"}}
    unit = {"path": "db.py", "sink_span": {"startLine": 5}}
    context = ep.EvidenceContext(unit=unit, read_text={"db.py": source}.get)
    explain = ep.SQL_INJECTION_PYTHON.explain_kept
    assert explain is not None
    shown = explain(kept, context)
    assert shown is not None and shown.rule_decision == sp.KEEP
    assert [(a.id, a.applies_to) for a in shown.assumptions] == [("environment_trusted", "db.py:5")]
    assert shown.proofs[0]["values"] == [
        {"state": "proven", "origin": "process environment", "path": "db.py", "line": 5}
    ]
    for mode in sp.MODES:
        decision = sp.decide(shown, mode=mode, declared={"environment_trusted": "x"})
        # Shown, never filtered: the rules kept the unit.
        assert (decision.decision, decision.code) == (sp.KEPT, sp.RULE_KEPT_CONDITIONAL)
        assert decision.state == sp.CONDITIONAL
    mixed = source.replace('os.environ["T"]', '(os.environ["T"], name)').replace("%s", "%s %s")
    other = ep.EvidenceContext(unit=unit, read_text={"db.py": mixed}.get)
    assert explain(kept, other) is None
    assert explain(filtered(G10), context) is None
