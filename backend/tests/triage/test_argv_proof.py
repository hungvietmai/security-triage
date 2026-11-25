"""Boundary rules of the constant argument-list proof (constant_argv_v1, rule G8).

The proof holds only for a list or tuple written at the call whose elements are string literals or
sys.executable bound by `import sys`, with no argument that can change what runs, on ASCII lines.
"""

import pytest

from app.triage.argv_proof import constant_argv_proof
from app.triage.sinks_python import locate_python_sinks


def _proof(body: str, header: str = "import subprocess\nimport sys\n") -> tuple[object, str]:
    source = header + body + "\n"
    (sink,) = locate_python_sinks("m.py", source)
    return constant_argv_proof(sink, source)


@pytest.mark.parametrize(
    "call",
    [
        'subprocess.run(["git", "status"])',
        'subprocess.check_output(("docker", "ps"), text=True, cwd="/srv")',
        'subprocess.Popen(args=[sys.executable, "-m", "pip"], stdout=subprocess.PIPE)',
        'subprocess.call(["echo", "a" "b", b"c"], shell=False)',
    ],
)
def test_constant_lists_are_proven(call: str) -> None:
    proof, why = _proof(call)
    assert why == ""
    assert proof is not None


@pytest.mark.parametrize(
    ("call", "reason"),
    [
        ('subprocess.run(["git", tag])', "element_not_constant"),
        ('subprocess.run(["echo", f"v{v}"])', "element_not_constant"),
        ('subprocess.run(["echo", "a" + "b"])', "element_not_constant"),
        ('subprocess.run(["git", *rest])', "element_not_constant"),
        ("subprocess.run(cmd)", "command_not_a_list_display"),
        ('subprocess.run("git status", shell=True)', "command_not_a_list_display"),
        ('subprocess.run(["git"], env=env)', "keyword_can_change_the_command"),
        ('subprocess.run(["git"], executable="/bin/sh")', "keyword_can_change_the_command"),
        ('subprocess.run(["git"], **options)', "keyword_can_change_the_command"),
        ('subprocess.run(["git"], shell=flag)', "shell_not_a_literal"),
        ('subprocess.Popen(["git"], 0, "/bin/sh")', "extra_positional_argument"),
        ('subprocess.run(["git", "é"])', "non_ascii_call"),
        ('subprocess.getoutput("ls")', "not_an_argument_list_call"),
    ],
)
def test_anything_else_is_not_proven(call: str, reason: str) -> None:
    proof, why = _proof(call)
    assert proof is None
    assert why == reason


@pytest.mark.parametrize(
    "header",
    [
        "import subprocess\nimport os as sys\n",
        "import subprocess\nimport sys\nsys = object()\n",
        "import subprocess\nfrom fake import sys\n",
        "import subprocess\n\ndef f():\n    import sys\n",
    ],
)
def test_sys_executable_needs_the_standard_module(header: str) -> None:
    proof, why = _proof('subprocess.run([sys.executable, "-V"])', header)
    assert proof is None
    assert why == "sys_not_the_standard_module"


def test_the_proof_records_its_elements_and_assumption() -> None:
    proof, _ = _proof('subprocess.run(["git", "describe"], shell=True)')
    assert isinstance(proof, dict)
    assert [e["text"] for e in proof["elements"]] == ['"git"', '"describe"']
    assert proof["program_literal"] is True
    assert proof["shell"] is True
    assert "A1" in proof["assumptions"]
