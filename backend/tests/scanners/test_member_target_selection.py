"""The CWE-89 member's Semgrep pass reads the same files alone and in a composite (D1).

In a composite, the first member (command-injection-v0.3) writes the worker's `.semgrepignore` into
the shared source before any tool runs, and the member passes run later on that folder.
sql-injection-v0.5 declares no selection, so its pass reads whatever the folder holds: the
composite's selection inside a composite, the source's own (or Semgrep's default) alone.
sql-injection-v0.7 declares the first member's selection and applies it itself, so both runs see one
ignore file with the same content. The fake Semgrep records the ignore files present when it is
invoked.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from app.core.config import get_settings
from app.scanners.passes import run_member_pass
from app.scanners.profile import (
    ProfileError,
    check_member_target_selections,
    load_member_profile,
)
from app.scanners.semgrep import TARGET_SELECTIONS, control_semgrep_targets

SHIPPED = "tests/\nbuild/\n"
NESTED = "*.py\n"


def _config(profile: str) -> dict[str, Any]:
    settings = get_settings()
    return dict(
        load_member_profile(settings.triage_root, f"profiles/{profile}/profile.json").configs[
            "python"
        ]
    )


class SeesIgnoreFiles:
    """Semgrep that writes an empty SARIF log and records the ignore files of its working folder."""

    def __init__(self) -> None:
        self.seen: dict[str, str] | None = None

    def __call__(self, argv, cwd, output, name, timeout, env=None):
        folder = Path(cwd)
        self.seen = {
            path.relative_to(folder).as_posix(): path.read_text(encoding="utf-8")
            for path in sorted(folder.rglob(".semgrepignore"))
        }
        target = Path(argv[argv.index("--output") + 1])
        target.write_text(json.dumps({"version": "2.1.0", "runs": []}), encoding="utf-8")
        return {"status": "completed", "exit_code": 0, "seconds": 1.0}


def _source(tmp_path: Path, name: str) -> Path:
    """A freshly extracted source that ships its own ignore files."""
    source = tmp_path / name
    (source / "tests").mkdir(parents=True)
    (source / "sub").mkdir()
    (source / "db.py").write_text("x = 1\n", encoding="utf-8")
    (source / "tests" / "test_db.py").write_text("x = 1\n", encoding="utf-8")
    (source / ".semgrepignore").write_text(SHIPPED, encoding="utf-8")
    (source / "sub" / ".semgrepignore").write_text(NESTED, encoding="utf-8")
    return source


def _pass(source: Path, config: dict[str, Any], tmp_path: Path) -> tuple[Any, SeesIgnoreFiles]:
    output = tmp_path / f"out-{source.name}"
    output.mkdir()
    semgrep = SeesIgnoreFiles()
    record, _, _ = run_member_pass(
        "semgrep",
        name="semgrep-sql-injection",
        config=config,
        source=source,
        output=output,
        snapshot_sha256="0" * 64,
        repository_root=get_settings().triage_root,
        invoke_fn=semgrep,
    )
    return record, semgrep


def test_a_member_with_a_declared_selection_reads_the_same_files_alone_and_in_a_composite(
    tmp_path,
):
    config = _config("sql-injection-v0.7")
    alone, _ = _pass_on(tmp_path, "alone", config, composite=False)
    inside, untouched = _pass_on(tmp_path, "inside", config, composite=True)
    worker = {".semgrepignore": TARGET_SELECTIONS["worker-controlled-v1"]}
    assert alone[1].seen == inside[1].seen == worker
    assert alone[0]["target_selection"] == inside[0]["target_selection"] == "worker-controlled-v1"
    # Inside the composite the first member's file is left as it is.
    assert untouched


def test_a_member_without_a_selection_reads_whatever_the_folder_holds(tmp_path):
    config = _config("sql-injection-v0.5")
    alone, _ = _pass_on(tmp_path, "alone", config, composite=False)
    inside, _ = _pass_on(tmp_path, "inside", config, composite=True)
    # Deviation D1: alone, the source's own ignore files decide; inside, the first member's.
    assert alone[1].seen == {".semgrepignore": SHIPPED, "sub/.semgrepignore": NESTED}
    assert inside[1].seen == {".semgrepignore": TARGET_SELECTIONS["worker-controlled-v1"]}
    assert "target_selection" not in alone[0] and "target_selection" not in inside[0]


def _pass_on(
    tmp_path: Path, name: str, config: dict[str, Any], *, composite: bool
) -> tuple[tuple[Any, SeesIgnoreFiles], bool]:
    source = _source(tmp_path, name)
    stamp = None
    if composite:
        # What the first member's pipeline does before any tool runs.
        control_semgrep_targets(source, "worker-controlled-v1")
        stamp = (source / ".semgrepignore").stat().st_mtime_ns
    result = _pass(source, config, tmp_path)
    untouched = stamp is not None and (source / ".semgrepignore").stat().st_mtime_ns == stamp
    return result, untouched


def test_a_composite_refuses_a_member_selection_the_first_member_does_not_make():
    settings = get_settings()
    first = load_member_profile(
        settings.triage_root, "profiles/command-injection-v0.2/profile.json"
    )
    assert first.configs["python"].get("semgrep_target_selection") is None
    member = load_member_profile(settings.triage_root, "profiles/sql-injection-v0.7/profile.json")
    with pytest.raises(ProfileError, match="sql-injection-v0.7 selects Semgrep targets"):
        check_member_target_selections([("command-injection", first), ("sql-injection", member)])
    same = load_member_profile(settings.triage_root, "profiles/command-injection-v0.3/profile.json")
    check_member_target_selections([("command-injection", same), ("sql-injection", member)])
