"""scripts/make_cell.py: the pinned A2 cells are exactly what the script writes for their member."""

import json
import shutil
from pathlib import Path

import pytest

from app.scanners.cells import load_cell
from scripts import make_cell

ROOT = Path(__file__).resolve().parents[2]
A2_CELLS = {
    "cell-cwe78-python-a2-base-v0.1": ("profiles/command-injection-v0.9/profile.json", "python"),
    "cell-cwe78-python-a2-flow-v0.1": ("profiles/command-injection-py-v0.3/profile.json", "python"),
    "cell-cwe78-javascript-a2-base-v0.1": (
        "profiles/command-injection-v0.11/profile.json",
        "javascript",
    ),
    "cell-cwe78-javascript-a2-flow-v0.1": (
        "profiles/command-injection-js-v0.2/profile.json",
        "javascript",
    ),
    "cell-cwe89-python-a2-standard-v0.1": ("profiles/sql-injection-v0.4/profile.json", "python"),
    "cell-cwe89-python-a2-deep-v0.1": ("profiles/sql-injection-v0.5/profile.json", "python"),
}


@pytest.mark.parametrize("cell_id", sorted(A2_CELLS))
def test_a_pinned_a2_cell_is_what_the_script_builds(cell_id):
    member, language = A2_CELLS[cell_id]
    stored = (ROOT / "profiles" / "cells" / cell_id / "cell.json").read_text(encoding="utf-8")
    built = make_cell.build(ROOT, member, language, cell_id, "A2")
    assert json.dumps(built, indent=2) + "\n" == stored
    assert "\r" not in stored


def test_the_script_writes_a_new_cell_once_and_never_overwrites(tmp_path, capsys):
    member = "profiles/command-injection-v0.9/profile.json"
    pinned = json.loads((ROOT / member).read_text(encoding="utf-8"))["files"]
    for relative in [member, make_cell.SPECIFICATION, *pinned]:
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, target)
    argv = ["--root", str(tmp_path), "--member", member, "--language", "python", "--cell-id", "c1"]
    assert make_cell.main(argv) == 0
    written = "profiles/cells/c1/cell.json"
    cell = load_cell(tmp_path, written)
    assert cell.a2_equivalent and cell.member.profile_id == "command-injection-v0.9"
    assert f"{written} {cell.manifest_sha256} a2_equivalent=True" in capsys.readouterr().out
    before = (tmp_path / written).read_bytes()
    assert make_cell.main(argv) == 1
    assert "never overwritten" in capsys.readouterr().err
    assert (tmp_path / written).read_bytes() == before
