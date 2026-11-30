"""V3 preserves v2 records and handles deeply nested, parseable source iteratively."""

import json

import pytest

from app.scanners import profile as profiles
from app.scanners.process import invoke
from app.triage.sinks_python import locate_python_sinks
from app.triage.sinks_python_v2 import PYTHON_LOCATOR_V2, locate_python_sinks_v2
from app.triage.sinks_python_v3 import PYTHON_LOCATOR_V3, locate_python_sinks_v3
from app.workflows.scans.analysis import _locate_sinks
from tests.triage.test_sinks_python_v2 import _profile

_PROCESS_IMPORTS = [
    ("import pexpect", "pexpect.spawn"),
    ("import pexpect", "pexpect.run"),
    ("from pexpect.popen_spawn import PopenSpawn", "PopenSpawn"),
    ("import anyio", "anyio.run_process"),
    ("import anyio", "anyio.open_process"),
]
_ALIASES = [
    ("import pexpect as px", "px.spawn"),
    ("from pexpect import run as launch", "launch"),
    ("from anyio import run_process as rp", "rp"),
    ("from anyio import open_process as op", "op"),
    ("from pexpect.popen_spawn import PopenSpawn as Launch", "Launch"),
    ("import pexpect", "pexpect.popen_spawn.PopenSpawn"),
    ("import pexpect.popen_spawn", "pexpect.popen_spawn.PopenSpawn"),
    ("import pexpect.popen_spawn as ps", "ps.PopenSpawn"),
    ("from pexpect import popen_spawn as ps", "ps.PopenSpawn"),
]
# All source fixtures used by test_sinks_python_v2.py, including dispatch inputs.
_V2_SOURCES = [
    """import subprocess
import os
import asyncio
subprocess.run(x, shell=True)
subprocess.run([a, b])
os.system(x)
asyncio.create_subprocess_shell(x)
""",
    "import pexpect\nimport pexpect.exceptions as pe\npexpect.spawn(command)\n",
    *[
        f"import subprocess\nsubprocess.run({command}, shell=True)\n"
        for command in ['"echo fixed"', "cmd", "[a, b]"]
    ],
    *[
        f"{imports}\n{callee}({command})\n"
        for imports, callee in _PROCESS_IMPORTS
        for command in ['"echo fixed"', "cmd", "[a, b]"]
    ],
    *[
        f"""{imports}
{callee}(cmd)

def run_process(command):
    return command
run_process(cmd)
"""
        for imports, callee in _ALIASES
    ],
    "from anyio import run_process\ndef run_process(cmd): pass\nrun_process(cmd)\n",
    "import pexpect as px\ndef px(cmd): pass\npx.spawn(cmd)\n",
    "from anyio import run_process as rp\ndef f(rp):\n    rp(cmd)\n",
    "import anyio\ndef f():\n    anyio = other\n    anyio.run_process(cmd)\n",
    "def f():\n    import anyio\nanyio.run_process(cmd)\n",
    "from .anyio import run_process\nrun_process(cmd)\n",
    """from anyio import run_process as rp

def f(rp):
    rp(cmd)
rp(cmd)
""",
    """import os
import anyio
import pexpect
label = 'é'; anyio.run_process([os.popen(cmd), arg], cwd=directory, **options)
pexpect.spawn(command=cmd, args=[arg])
anyio.sleep(1)
""",
    "import os\nos.system(cmd)\n",
    "import anyio\nanyio.run_process(cmd)\n",
    "import pexpect\nimport pexpect.exceptions\npexpect.spawn(c)\n",
    "import anyio\nimport anyio.to_thread\nanyio.run_process(c)\n",
    "import pexpect.exceptions\nimport pexpect\npexpect.spawn(c)\n",
    "import pexpect.exceptions\npexpect.spawn(c)\n",
    "import os.path\nimport pexpect\npexpect.spawn(c)\n",
    "import os.path\nos.system(c)\n",
]


@pytest.mark.parametrize("source", _V2_SOURCES)
def test_v3_equals_v2(source):
    assert locate_python_sinks_v3("demo.py", source) == locate_python_sinks_v2("demo.py", source)


@pytest.mark.parametrize(
    "source",
    [
        """import anyio
async def outer():
    import pexpect as px
    px.spawn(cmd)
    class Inner:
        anyio = other
        anyio.run_process(cmd)
        def method(self):
            px.spawn(cmd)
    anyio.run_process(cmd)
anyio.open_process(cmd)
""",
        """import pexpect
f = lambda pexpect: pexpect.spawn(cmd)
g = lambda: pexpect.spawn(cmd)
def outer():
    global pexpect
    pexpect.spawn(cmd)
def other():
    try:
        pexpect.spawn(cmd)
    except Exception as pexpect:
        pass
pexpect.spawn(cmd)
""",
        """import anyio
def outer():
    from pexpect import run as rp
    def inner():
        nonlocal rp
        rp(cmd)
    rp(cmd)
    def local():
        import other as anyio
        anyio.run_process(cmd)
    anyio.run_process(cmd)
anyio.run_process(cmd)
""",
    ],
)
def test_v3_preserves_nested_scope_bindings(source):
    assert locate_python_sinks_v3("scope.py", source) == locate_python_sinks_v2("scope.py", source)


@pytest.mark.parametrize("shape", ["addition", "elif", "attribute"])
def test_v3_parses_deep_nesting(shape):
    imports = "import os\nimport pexpect\n"
    if shape == "addition":
        source = imports + "value = " + " + ".join(["x"] * 599 + ["pexpect.spawn(cmd)"]) + "\n"
    elif shape == "elif":
        source = imports + "if flag:\n    pass\n"
        source += "".join(f"elif flag_{index}:\n    pass\n" for index in range(600))
        source += "else:\n    pexpect.spawn(cmd)\n"
    else:
        source = imports + "pexpect." + "child." * 1200 + "spawn(cmd)\npexpect.spawn(cmd)\n"
    source += "os.system(cmd)\n"
    legacy = locate_python_sinks("deep.py", source)
    with pytest.raises(RecursionError):
        locate_python_sinks_v2("deep.py", source)
    sinks = locate_python_sinks_v3("deep.py", source)
    assert [sink["sink_kind"] for sink in sinks] == ["pexpect.spawn", "os.system"]
    assert sinks[0]["args"][0]["text"] == "cmd"
    assert sinks[1:] == legacy


@pytest.mark.parametrize("source", ["print 'Python 2'\n", "def broken(:", "x = " + "(" * 600])
def test_v3_unparsed_equals_v1(tmp_path, source):
    for locator in (locate_python_sinks, locate_python_sinks_v2, locate_python_sinks_v3):
        with pytest.raises(SyntaxError):
            locator("bad.py", source)
    profile = _profile(tmp_path, "python")
    args = ("python", profile, tmp_path, tmp_path, {"bad.py": source})
    sinks, step, unparsed = _locate_sinks(*args, {}, invoke)
    current = _locate_sinks(*args, {"python_locator": PYTHON_LOCATOR_V3}, invoke)
    assert current == (sinks, {**step, "unparsed_files": ["bad.py"]}, unparsed)
    assert unparsed == ["bad.py"]
    assert step["status"] == "partial"


@pytest.mark.parametrize("invalid_paths", [[], ["z.py", "a.py"]])
def test_v3_step_records_unparsed_files(tmp_path, invalid_paths):
    profile = _profile(tmp_path, "python")
    sources = {path: "def broken(:" for path in invalid_paths}
    sources["ok.py"] = "import os\nos.system(cmd)\n"
    args = ("python", profile, tmp_path, tmp_path, sources)
    legacy = _locate_sinks(*args, {}, invoke)
    v2 = _locate_sinks(*args, {"python_locator": PYTHON_LOCATOR_V2}, invoke)
    v3 = _locate_sinks(*args, {"python_locator": PYTHON_LOCATOR_V3}, invoke)
    expected = {"status": "completed", "raw_findings": 1}
    if invalid_paths:
        expected = {
            "status": "partial",
            "raw_findings": 1,
            "error": "2 Python file(s) could not be parsed; no call located there",
        }
    assert legacy == v2
    assert legacy[1] == expected
    assert json.dumps(legacy[1]) == json.dumps(v2[1])
    assert v3 == (legacy[0], {**expected, "unparsed_files": sorted(invalid_paths)}, legacy[2])


def test_v3_dispatch_locates_deep_source(tmp_path):
    profile = _profile(tmp_path, "python")
    source = "import pexpect\nx = " + " + ".join(["x"] * 599 + ["pexpect.spawn(cmd)"]) + "\n"
    args = ("python", profile, tmp_path, tmp_path, {"deep.py": source})
    _, previous, unparsed = _locate_sinks(*args, {"python_locator": PYTHON_LOCATOR_V2}, invoke)
    assert previous["status"] == "partial"
    assert unparsed == ["deep.py"]
    sinks, step, unparsed = _locate_sinks(*args, {"python_locator": PYTHON_LOCATOR_V3}, invoke)
    assert [sink["sink_kind"] for sink in sinks] == ["pexpect.spawn"]
    assert step == {"status": "completed", "raw_findings": 1, "unparsed_files": []}
    assert unparsed == []


def test_profile_accepts_v3_for_python_only(tmp_path):
    assert PYTHON_LOCATOR_V3 in profiles.PYTHON_LOCATORS
    profile = _profile(tmp_path, "python", python_locator=PYTHON_LOCATOR_V3)
    assert profile.configs["python"]["python_locator"] == PYTHON_LOCATOR_V3
    with pytest.raises(profiles.ProfileError, match="Python configs only"):
        _profile(tmp_path, "javascript", python_locator=PYTHON_LOCATOR_V3)
