"""A constant-command proof of an outer call must not filter an alert of a call nested in its
keyword argument (candidate int2, S7; default path, profile command-injection-v0.9).

Reproductions of the independent review (RESULT-python-default-g8-review-opus.md), with the
controls: the same calls without the nested part keep their decisions. Tools are scripted at the
pipeline boundary; the locator, reconciliation, assessment and adjudication are the real code.
"""

import json
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.core.config import get_settings
from app.scanners import bandit
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import load_profile
from app.scanners.provenance import pinned_file
from app.scanners.semgrep import stage_rule
from app.triage.argv_proof import constant_argv_proof
from app.triage.const_origin import constant_origin_proof
from app.triage.sinks_python import locate_python_sinks
from app.workflows.scans.analysis import scan_language

ROOT = get_settings().triage_root
SNAP = "a" * 64


def _finding(raw_id, rule_id, region, severity="LOW"):
    return {
        "raw_id": raw_id,
        "tool": raw_id.split(":")[0],
        "snapshot_sha256": SNAP,
        "rule_id": rule_id,
        "reported_path": "app.py",
        "reported_region": dict(region),
        "reported_cwes": ["CWE-78"],
        "message": "command execution",
        "sink_identity": None,
        "mapping_status": "unresolved",
        "technical_verdict": "unresolved",
        "scope_verdict": "unresolved",
        "raw_result": {"properties": {"issue_severity": severity, "issue_confidence": "HIGH"}},
    }


def _argv_evidence(sink, prefix):
    out = []
    for index, item in enumerate(sink["args"][0].get("sequence_items", [])):
        out.append(_finding(f"semgrep-evidence:{prefix}e{index}", "x.st-argv-element", item))
        out.append(
            _finding(f"semgrep-evidence:{prefix}c{index}", "x.st-argv-constant-element", item)
        )
    return out


def _scan(tmp_path, name, source, findings, evidence):
    src, out = tmp_path / name / "source", tmp_path / name / "output"
    src.mkdir(parents=True)
    out.mkdir(parents=True)
    (src / "app.py").write_text(source, encoding="utf-8", newline="")

    def run(**kwargs):
        root = kwargs["repository_root"]
        for index, rule in enumerate(kwargs["semgrep_rules"]):
            stage_rule(rule, out / f"rule-{index}.yaml", repository_root=root)
        shutil.copyfile(pinned_file(kwargs["bandit"]["config"], root), out / bandit.STAGED_CONFIG)
        step = {"status": "completed", "exit_code": 0, "argv": ["tool"]}
        steps = {
            t: dict(step)
            for t in ("semgrep", "codeql", "bandit", "semgrep-evidence", "codeql-evidence")
        }
        return PipelineResult(
            status="completed",
            steps=steps,  # type: ignore[arg-type]
            findings=json.loads(json.dumps(findings)),
            codeql_query_files=kwargs["codeql_query_sha256"],
            codeql_pack_manifest="name: codeql/queries\n",
            evidence_findings=json.loads(json.dumps(evidence)),
        )

    result = scan_language(
        "python",
        profile=load_profile(ROOT, "profiles/command-injection-v0.9/profile.json"),
        settings=SimpleNamespace(codeql_home=Path("/opt/codeql"), scanner_workers=1),  # type: ignore[arg-type]
        source=src,
        files=["app.py"],
        output=out,
        snapshot_sha256=SNAP,
        run_pipeline_fn=run,
        invoke_fn=lambda *a, **k: {"status": "completed", "exit_code": 0},  # type: ignore[arg-type]
    )
    assert result.pipeline.status == "completed"
    by_unit = {a["unit_id"]: a for a in result.assessments}
    rows = {}
    for unit in result.units:
        a = by_unit[unit["unit_id"]]
        for raw in unit["raw_finding_ids"]:
            reason: dict[str, Any] = next(
                (r for r in (a["adjudication"].get("reasons") or []) if r["raw_id"] == raw), {}
            )
            rows[raw] = (
                unit["sink_span"],
                unit["mapping_status"],
                a["disposition"],
                a["adjudication"].get("rules"),
                reason.get("status"),
                reason.get("refuted_by"),
            )
    return rows


def _report(tag, sinks, rows):
    print(f"\n{tag} sinks:", [(s["sink_kind"], s["span"]) for s in sinks])
    for raw, row in sorted(rows.items()):
        print(
            f"{tag} {raw}: call={row[0]} status={row[1]} disp={row[2]} rules={row[3]} "
            f"reason={row[4]} by={row[5]}"
        )


# P1: os.popen(cmd) nested in an inert keyword (input=) of a constant-argv call.
P1 = (
    "import os\n"
    "import subprocess\n"
    "\n"
    "\n"
    "def sort_lines(cmd):\n"
    '    subprocess.run(["sort"], input=os.popen(cmd).read(), text=True, check=True)\n'
)


def _p1_case(source):
    sinks = locate_python_sinks("app.py", source)
    outer = next(s for s in sinks if s["sink_kind"] == "subprocess.run")
    inner = next(s for s in sinks if s["sink_kind"] == "os.popen")
    findings = [
        _finding("bandit:0:0", "B603", outer["span"]),
        _finding("bandit:0:1", "B607", outer["span"]),
        _finding("bandit:0:2", "B605", inner["span"], severity="HIGH"),
    ]
    return sinks, findings, _argv_evidence(outer, "a")


def test_p1_b605_of_a_nested_os_popen_is_not_filtered_by_the_outer_calls_g8(tmp_path):
    sinks, findings, evidence = _p1_case(P1)
    rows = _scan(tmp_path, "p1", P1, findings, evidence)
    _report("P1", sinks, rows)
    assert rows["bandit:0:2"][2] != "filtered", "B605 (os.popen(cmd)) filtered by G8 of run()"


def test_p1_control_same_calls_not_nested(tmp_path):
    source = (
        "import os\n"
        "import subprocess\n"
        "\n"
        "\n"
        "def sort_lines(cmd):\n"
        "    data = os.popen(cmd).read()\n"
        '    subprocess.run(["sort"], input=data, text=True, check=True)\n'
    )
    sinks, findings, evidence = _p1_case(source)
    rows = _scan(tmp_path, "p1c", source, findings, evidence)
    _report("P1-control", sinks, rows)
    assert rows["bandit:0:2"][2] == "review"


# P1b: the pipeline idiom; Semgrep subprocess-shell-true focuses on `True` inside the inner call.
P1B = (
    "import subprocess\n"
    "\n"
    "\n"
    "def grep_errors(cmd):\n"
    '    subprocess.run(["grep", "error"], '
    "stdin=subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE).stdout, check=True)\n"
)


def test_p1b_b602_of_a_nested_popen_is_not_filtered_by_the_outer_calls_g8(tmp_path):
    sinks = locate_python_sinks("app.py", P1B)
    outer = next(s for s in sinks if s["sink_kind"] == "subprocess.run")
    inner = next(s for s in sinks if s["sink_kind"] == "subprocess.Popen")
    true = next(a for a in inner["args"] if a["keyword"] == "shell")["span"]
    findings = [
        _finding("bandit:0:0", "B603", outer["span"]),
        _finding("bandit:0:1", "B607", outer["span"]),
        _finding("bandit:0:2", "B602", inner["span"], severity="HIGH"),
        _finding("semgrep:0:0", "tmp.subprocess-shell-true", true),
    ]
    rows = _scan(tmp_path, "p1b", P1B, findings, _argv_evidence(outer, "a"))
    _report("P1b", sinks, rows)
    assert rows["bandit:0:2"][2] != "filtered", "B602 (Popen(cmd, shell=True)) filtered by G8"


# P2: nested call inside an argv element, and inside env= : G8's proof refuses both.
def test_p2_nested_call_in_argv_or_env_is_attached_but_not_filtered(tmp_path):
    for tag, line in (
        ("argv", '    subprocess.run(["sort", os.popen(cmd).read()], check=True)\n'),
        ("env", '    subprocess.run(["sort"], env={"X": os.popen(cmd).read()}, check=True)\n'),
    ):
        source = "import os\nimport subprocess\n\n\ndef f(cmd):\n" + line
        sinks, findings, evidence = _p1_case(source)
        rows = _scan(tmp_path, f"p2{tag}", source, findings, evidence)
        _report(f"P2-{tag}", sinks, rows)
        assert rows["bandit:0:2"][2] == "review"


# P5: G2 path: literal shell command outside, unrated B603 of a nested call with a user program.
P5 = (
    "import subprocess\n"
    "\n"
    "\n"
    "def count(prog):\n"
    '    subprocess.check_output("wc -l", shell=True, input=subprocess.check_output([prog]))\n'
)


def test_p5_b603_of_a_nested_call_is_filtered_by_the_outer_literal_g2(tmp_path):
    sinks = locate_python_sinks("app.py", P5)
    outer = next(s for s in sinks if s["span"]["startColumn"] == 5)
    inner = next(s for s in sinks if s is not outer)
    findings = [
        _finding("bandit:0:0", "B602", outer["span"], severity="LOW"),
        _finding("bandit:0:1", "B603", inner["span"]),
    ]
    rows = _scan(tmp_path, "p5", P5, findings, [])
    _report("P5", sinks, rows)
    assert rows["bandit:0:1"][2] != "filtered", "B603 of check_output([prog]) filtered by G2"


# The control keeps its decision, and the proofs themselves are refused for the nested value.
CONTROL = (
    "import os\n"
    "import subprocess\n"
    "\n"
    "\n"
    "def sort_lines(cmd):\n"
    "    data = os.popen(cmd).read()\n"
    '    subprocess.run(["sort"], input=data, text=True, check=True)\n'
)
BENIGN_CALLS = (
    "import os\nimport subprocess\n\n\ndef f(entry):\n"
    '    subprocess.run(["git", "status"], cwd=str(entry), stdout=open(os.devnull, "w"),\n'
    "                   timeout=int(os.environ.get('T', 5)), check=True)\n"
)
PLAIN_KEYWORDS = (
    "import subprocess\n\n\ndef f():\n"
    '    subprocess.run(["sort"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, cwd="/srv",\n'
    "                   timeout=10, capture_output=True, text=True, check=True, input=b'x')\n"
)


def _outer(source: str):
    sinks = locate_python_sinks("app.py", source)
    return next(s for s in sinks if s["sink_kind"] == "subprocess.run")


@pytest.mark.parametrize("prove", [constant_argv_proof, constant_origin_proof], ids=["G8", "G9"])
@pytest.mark.parametrize(
    "source",
    [P1, P1B, BENIGN_CALLS],
    ids=["nested-os.popen", "nested-Popen", "any-call-cwd-str"],
)
def test_a_keyword_value_that_is_a_call_refuses_the_constant_command_proof(prove, source):
    proof, why = prove(_outer(source), source)
    assert proof is None and why == "keyword_value_holds_a_call"


@pytest.mark.parametrize("prove", [constant_argv_proof, constant_origin_proof], ids=["G8", "G9"])
@pytest.mark.parametrize(
    "source",
    [CONTROL, PLAIN_KEYWORDS],
    ids=["name", "literals-and-dotted"],
)
def test_literals_names_and_dotted_names_keep_the_proof(prove, source):
    proof, why = prove(_outer(source), source)
    assert proof is not None, why


def test_p1_control_run_alerts_keep_their_decision(tmp_path):
    sinks, findings, evidence = _p1_case(CONTROL)
    rows = _scan(tmp_path, "ctl", CONTROL, findings, evidence)
    assert rows["bandit:0:0"][2] == "filtered" and rows["bandit:0:1"][2] == "filtered"
    assert rows["bandit:0:2"][2] == "review"
