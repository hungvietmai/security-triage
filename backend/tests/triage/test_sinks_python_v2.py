"""Opt-in Python locator extends v1 without changing its records or failure handling."""

import ast
import json
from pathlib import Path
from typing import Any

import pytest

from app.scanners import profile as profiles
from app.scanners.process import invoke
from app.triage.sinks_python import locate_python_sinks
from app.triage.sinks_python_v2 import PYTHON_LOCATOR_V2, locate_python_sinks_v2
from app.workflows.scans.analysis import _locate_sinks
from tests.scanners.test_profile import _sha, _write_profile


def test_v2_equals_v1_on_v1_calls():
    source = """import subprocess
import os
import asyncio
subprocess.run(x, shell=True)
subprocess.run([a, b])
os.system(x)
asyncio.create_subprocess_shell(x)
"""
    assert locate_python_sinks_v2("demo.py", source) == locate_python_sinks("demo.py", source)


def test_aliased_sibling_import_keeps_pexpect_spawn_located():
    source = "import pexpect\nimport pexpect.exceptions as pe\npexpect.spawn(command)\n"
    (sink,) = locate_python_sinks_v2("demo.py", source)
    assert sink["sink_kind"] == "pexpect.spawn"
    assert sink["span"]["startLine"] == 3


@pytest.mark.parametrize(
    ("imports", "callee", "canonical"),
    [
        ("import pexpect", "pexpect.spawn", "pexpect.spawn"),
        ("import pexpect", "pexpect.run", "pexpect.run"),
        (
            "from pexpect.popen_spawn import PopenSpawn",
            "PopenSpawn",
            "pexpect.popen_spawn.PopenSpawn",
        ),
        ("import anyio", "anyio.run_process", "anyio.run_process"),
        ("import anyio", "anyio.open_process", "anyio.open_process"),
    ],
)
@pytest.mark.parametrize("command", ['"echo fixed"', "cmd", "[a, b]"])
def test_v2_locates_pexpect_and_anyio(imports, callee, canonical, command):
    source = f"{imports}\n{callee}({command})\n"
    (sink,) = locate_python_sinks_v2("demo.py", source)
    assert sink["sink_kind"] == canonical
    assert sink["callee"] == callee
    assert sink["path"] == "demo.py"
    # V1 represents command forms through argument metadata, with no separate role field.
    reference = locate_python_sinks(
        "demo.py", f"import subprocess\nsubprocess.run({command}, shell=True)\n"
    )[0]["args"][0]
    argument = sink["args"][0]
    for key in ("position", "keyword", "text", "value_kind", "literal_bool"):
        assert argument.get(key) == reference.get(key)
    if command == "[a, b]":
        assert len(argument["sequence_items"]) == len(reference["sequence_items"]) == 2
    call = next(node for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Call))
    assert argument["span"]["startColumn"] == call.args[0].col_offset + 1
    assert call.end_col_offset is not None
    assert sink["span"]["endColumn"] == call.end_col_offset + 1


@pytest.mark.parametrize(
    ("imports", "callee", "canonical"),
    [
        ("import pexpect as px", "px.spawn", "pexpect.spawn"),
        ("from pexpect import run as launch", "launch", "pexpect.run"),
        ("from anyio import run_process as rp", "rp", "anyio.run_process"),
        ("from anyio import open_process as op", "op", "anyio.open_process"),
        (
            "from pexpect.popen_spawn import PopenSpawn as Launch",
            "Launch",
            "pexpect.popen_spawn.PopenSpawn",
        ),
        ("import pexpect", "pexpect.popen_spawn.PopenSpawn", "pexpect.popen_spawn.PopenSpawn"),
        (
            "import pexpect.popen_spawn",
            "pexpect.popen_spawn.PopenSpawn",
            "pexpect.popen_spawn.PopenSpawn",
        ),
        ("import pexpect.popen_spawn as ps", "ps.PopenSpawn", "pexpect.popen_spawn.PopenSpawn"),
        (
            "from pexpect import popen_spawn as ps",
            "ps.PopenSpawn",
            "pexpect.popen_spawn.PopenSpawn",
        ),
    ],
)
def test_v2_resolves_aliases_and_shadowing(imports, callee, canonical):
    source = f"""{imports}
{callee}(cmd)
def run_process(command):
    return command
run_process(cmd)
"""
    (sink,) = locate_python_sinks_v2("aliases.py", source)
    assert sink["sink_kind"] == canonical
    assert sink["callee"] == callee


@pytest.mark.parametrize(
    "source",
    [
        "from anyio import run_process\ndef run_process(cmd): pass\nrun_process(cmd)\n",
        "import pexpect as px\ndef px(cmd): pass\npx.spawn(cmd)\n",
        "from anyio import run_process as rp\ndef f(rp):\n    rp(cmd)\n",
        "import anyio\ndef f():\n    anyio = other\n    anyio.run_process(cmd)\n",
        "def f():\n    import anyio\nanyio.run_process(cmd)\n",
        "from .anyio import run_process\nrun_process(cmd)\n",
    ],
)
def test_v2_does_not_locate_shadowed_or_unimported_names(source):
    assert locate_python_sinks_v2("shadow.py", source) == []


def test_v2_keeps_outer_import_when_a_local_name_is_shadowed():
    source = """from anyio import run_process as rp
def f(rp):
    rp(cmd)
rp(cmd)
"""
    (sink,) = locate_python_sinks_v2("scope.py", source)
    assert sink["span"]["startLine"] == 4


def test_v2_keeps_v1_order_and_argument_metadata():
    source = """import os
import anyio
import pexpect
label = 'é'; anyio.run_process([os.popen(cmd), arg], cwd=directory, **options)
pexpect.spawn(command=cmd, args=[arg])
anyio.sleep(1)
"""
    sinks = locate_python_sinks_v2("mixed.py", source)
    assert [sink["sink_kind"] for sink in sinks] == [
        "anyio.run_process",
        "os.popen",
        "pexpect.spawn",
    ]
    assert sinks[1] == locate_python_sinks("mixed.py", source)[0]
    assert [arg["keyword"] for arg in sinks[0]["args"]] == [None, "cwd", None]
    assert [arg["text"] for arg in sinks[2]["args"]] == ["cmd", "[arg]"]


def _profile(root: Path, language: str, **extra: Any) -> profiles.ScanProfile:
    manifest = _write_profile(root)
    config_path = root / "js.json"
    config = {**json.loads(config_path.read_text(encoding="utf-8")), "language": language, **extra}
    data = json.dumps(config).encode("utf-8")
    config_path.write_bytes(data)
    manifest["files"]["js.json"] = _sha(data)
    manifest["languages"] = {language: manifest["languages"]["javascript"]}
    (root / "profile.json").write_text(json.dumps(manifest), encoding="utf-8")
    return profiles.load_profile(root, "profile.json")


def test_v2_keeps_unparsed_files_partial(tmp_path):
    profile = _profile(tmp_path, "python")
    sources = {"bad.py": "def broken(:", "ok.py": "import os\nos.system(cmd)\n"}
    args = ("python", profile, tmp_path, tmp_path, sources)
    legacy = _locate_sinks(*args, {}, invoke)
    current = _locate_sinks(*args, {"python_locator": PYTHON_LOCATOR_V2}, invoke)
    assert current == legacy
    assert current[1]["status"] == "partial"
    assert current[2] == ["bad.py"]


def test_v2_dispatch_is_opt_in(tmp_path):
    profile = _profile(tmp_path, "python")
    sources = {"new.py": "import anyio\nanyio.run_process(cmd)\n"}
    args = ("python", profile, tmp_path, tmp_path, sources)
    assert _locate_sinks(*args, {}, invoke) == ([], {"status": "completed", "raw_findings": 0}, [])
    sinks, step, unparsed = _locate_sinks(*args, {"python_locator": PYTHON_LOCATOR_V2}, invoke)
    assert [sink["sink_kind"] for sink in sinks] == ["anyio.run_process"]
    assert step == {"status": "completed", "raw_findings": 1}
    assert unparsed == []


def test_profile_accepts_the_locator_for_python_only(tmp_path):
    assert profiles.PYTHON_LOCATORS == frozenset({PYTHON_LOCATOR_V2, "python-sinks-v3"})
    profile = _profile(tmp_path, "python", python_locator=PYTHON_LOCATOR_V2)
    assert profile.configs["python"]["python_locator"] == PYTHON_LOCATOR_V2
    with pytest.raises(profiles.ProfileError, match="Python configs only"):
        _profile(tmp_path, "javascript", python_locator=PYTHON_LOCATOR_V2)
    with pytest.raises(profiles.ProfileError, match="Unknown Python locator"):
        _profile(tmp_path, "python", python_locator="python-sinks-v99")


@pytest.mark.parametrize("value", [None, 1, [], {}])
def test_profile_refuses_invalid_locator_values(tmp_path, value):
    with pytest.raises(profiles.ProfileError, match="Unknown Python locator"):
        _profile(tmp_path, "python", python_locator=value)


@pytest.mark.parametrize(
    "source",
    [
        "import pexpect\nimport pexpect.exceptions\npexpect.spawn(c)\n",
        "import anyio\nimport anyio.to_thread\nanyio.run_process(c)\n",
        "import pexpect.exceptions\nimport pexpect\npexpect.spawn(c)\n",
        "import pexpect.exceptions\npexpect.spawn(c)\n",
    ],
)
def test_v2_sibling_submodule_import_keeps_the_head_binding(source):
    assert len(locate_python_sinks_v2("sub.py", source)) == 1


def test_v2_non_b1_dotted_import_changes_nothing_else():
    source = "import os.path\nimport pexpect\npexpect.spawn(c)\n"
    assert len(locate_python_sinks_v2("dotted.py", source)) == 1
    assert locate_python_sinks_v2("dotted.py", "import os.path\nos.system(c)\n") == []
