"""Boundary rules of the constant-origin proof (const-origin-v1).

The proof holds when the command of a located process call is built from constants only: literals,
formatting and concatenation of constants, a list or tuple of constants, `sys.executable`, and names
bound exactly once to such a value. Anything that can change what runs keeps the call unproven.
"""

import pytest

from app.triage.const_origin import constant_origin_proof, constant_origin_proofs
from app.triage.sinks_python import locate_python_sinks

HEADER = "import os\nimport shlex\nimport subprocess\nimport sys\n"


def _proof(body: str) -> tuple[dict[str, object] | None, str]:
    source = HEADER + body + "\n"
    (sink,) = locate_python_sinks("m.py", source)
    return constant_origin_proof(sink, source)


PROVEN = [
    'os.system("xdpyinfo >/dev/null 2>&1")',
    'subprocess.check_output("hostname")',
    'subprocess.Popen("cd", shell=True)',
    'def f():\n    script = "install_grafana.sh"\n    os.system("rm -f %s" % script)',
    'NAME = "_test"\ndef f():\n    args = [sys.executable, "web2py.py", "-K", NAME]\n'
    "    subprocess.call(args)",
    'TOOL = ["ajenti-dev-multitool", "--build"]\ndef f(path):\n'
    "    subprocess.Popen(TOOL, cwd=path)",
    'def f():\n    port = 8080\n    os.system(f"fuser -k {port}/tcp")',
    'os.system("{} --version".format("git"))',
    'os.system(" ".join(["git", "status"]))',
    'subprocess.call(shlex.split("git status --short"))',
    'def f(verbose):\n    subprocess.call(["make", "-v" if verbose else "-s"])',
    'def f():\n    base = "pyinstaller --clean "\n    os.system(base + "web2py.spec")',
    'os.execv(sys.executable, [sys.executable, "-m", "unittest"])',
    'def f(flag):\n    if flag:\n        cmd = "ls -l"\n        os.system(cmd)',
    'subprocess.run(["git", "status"], check=True, cwd="/srv", stdout=subprocess.PIPE)',
]


@pytest.mark.parametrize("body", PROVEN)
def test_commands_built_from_constants_are_proven(body: str) -> None:
    proof, why = _proof(body)
    assert why == ""
    assert proof is not None
    assert proof["id"] == "const-origin-v1"


KEPT = [
    ("def f(cmd):\n    os.system(cmd)", "parameter"),
    (
        'def f(flag, user):\n    cmd = "ls"\n    if flag:\n        cmd = user\n    os.system(cmd)',
        "name_not_bound_exactly_once",
    ),
    ("def f(cmds):\n    for cmd in cmds:\n        os.system(cmd)", "name_not_bound_exactly_once"),
    (
        'def f(user):\n    args = ["ls"]\n    args.append(user)\n    subprocess.call(args)',
        "list_read_elsewhere",
    ),
    (
        'def f(user):\n    cmd = "ls "\n    cmd += user\n    os.system(cmd)',
        "name_not_bound_exactly_once",
    ),
    ('CMD = "ls"\ndef f(CMD):\n    os.system(CMD)', "parameter"),
    (
        'CMD = "ls"\ndef switch(v):\n    global CMD\n    CMD = v\ndef f():\n    os.system(CMD)',
        "name_declared_global_or_nonlocal",
    ),
    (
        'def f(user):\n    shared = "ls"\n    def change():\n        nonlocal shared\n'
        "        shared = user\n    change()\n    os.system(shared)",
        "name_declared_global_or_nonlocal",
    ),
    ('def f(env):\n    subprocess.call(["ls"], env=env)', "keyword_can_change_the_command"),
    ('def f(p):\n    subprocess.call(["ls"], executable=p)', "keyword_can_change_the_command"),
    ('def f(o):\n    subprocess.call(["ls"], **o)', "keyword_can_change_the_command"),
    ("def f(a):\n    subprocess.call(*a)", "command_argument_not_unique"),
    ('def f(name):\n    os.system("rm -f %s" % name)', "parameter"),
    ('class R:\n    def f(self):\n        os.system(f"ls {self.path}")', "attribute"),
    (
        'def f(user):\n    args = ["ls"]\n    other = args\n    other.append(user)\n'
        "    subprocess.call(args)",
        "list_read_elsewhere",
    ),
    (
        'def add(x):\n    x.append("y")\ndef f():\n    args = ["ls"]\n    add(args)\n'
        "    subprocess.call(args)",
        "list_read_elsewhere",
    ),
    ("def f(pair):\n    cmd, other = pair\n    os.system(cmd)", "name_not_bound_exactly_once"),
    (
        'ARGS = ["ls"]\ndef add(x):\n    ARGS.append(x)\ndef f():\n    subprocess.call(ARGS)',
        "list_read_elsewhere",
    ),
    (
        "def f(opener):\n    with opener() as cmd:\n        os.system(cmd)",
        "name_not_bound_exactly_once",
    ),
    ('def f(flag):\n    subprocess.call("ls", shell=flag)', "shell_not_a_literal"),
    ('def f(flag, user):\n    os.system("ls" if flag else user)', "parameter"),
    ('def f(get):\n    subprocess.call(["ls", get()])', "call"),
    ('def f(rest):\n    subprocess.call(["ls", *rest])', "starred_element"),
    ('def f(sys):\n    subprocess.call([sys.executable, "x.py"])', "attribute"),
    ("def f(user):\n    if (cmd := user):\n        os.system(cmd)", "name_not_bound_exactly_once"),
    ('def f(table):\n    os.system(table["cmd"])', "unsupported_expression"),
    ("def f(get):\n    cmd = get()\n    os.system(cmd)", "call"),
    ('def f(n):\n    subprocess.Popen(["ls"], 0, n)', "extra_positional_argument"),
    ('def f(u):\n    subprocess.call(["ls"], user=u)', "keyword_can_change_the_command"),
    ('def f(m):\n    os.popen("ls", m)', "extra_positional_argument"),
    # A class body reads its own names before the module's: the module constant does not decide.
    ('CMD = "ls"\nclass R:\n    CMD = input()\n    os.system(CMD)', "name_in_class_body"),
]


@pytest.mark.parametrize(("body", "reason"), KEPT)
def test_anything_that_can_change_the_command_is_not_proven(body: str, reason: str) -> None:
    proof, why = _proof(body)
    assert proof is None
    assert why == reason


def test_a_call_that_was_not_located_or_not_covered_is_not_proven() -> None:
    assert constant_origin_proof(None, "x = 1\n") == (None, "call_not_located")
    source = HEADER + 'os.spawnv(os.P_WAIT, "/bin/ls", ["ls"])\n'
    sinks = locate_python_sinks("m.py", source)
    assert all(constant_origin_proof(sink, source)[0] is None for sink in sinks)


def test_the_proof_records_what_it_rests_on() -> None:
    proof, _ = _proof('def f():\n    script = "a.sh"\n    os.system("rm -f %s" % script)')
    assert proof is not None
    assert proof["sink_kind"] == "os.system"
    assert proof["names"] == {"script": 6}
    assert proof["literal_at_the_call"] is False
    assert proof["forms"] == ["%"]
    literal, _ = _proof('os.system("ls -l")')
    assert literal is not None
    assert literal["literal_at_the_call"] is True
    assert literal["names"] == {}


def test_proofs_are_keyed_like_the_argument_list_proofs() -> None:
    source = HEADER + 'os.system("ls")\n\n\ndef f(cmd):\n    os.system(cmd)\n'
    sinks = locate_python_sinks("m.py", source)
    found = constant_origin_proofs(sinks, {"m.py": source})
    assert len(found) == 2
    proven = [value for value in found.values() if value["id"] == "const-origin-v1"]
    kept = [value for value in found.values() if value["id"] is None]
    assert len(proven) == 1
    assert kept == [{"id": None, "not_proven": "parameter"}]


def test_a_file_that_does_not_parse_proves_nothing() -> None:
    source = HEADER + 'os.system("ls")\n'
    (sink,) = locate_python_sinks("m.py", source)
    assert constant_origin_proof(sink, "def broken(:\n") == (None, "source_unparsable")
