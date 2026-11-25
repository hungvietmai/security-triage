"""The Joern adapter of rule G9: seeds in, confirmed calls out, nothing confirmed on failure."""

import hashlib
import json
from pathlib import Path
from typing import Any

from app.scanners.joern import (
    JOERN_STEP,
    ambiguous_paths,
    installed_version,
    run_joern_confirm,
)
from app.scanners.process import ProcessRecord

SEEDS = [("app.py", 4, "subprocess.check_output"), ("app.py", 9, "os.system")]


def _spec(root: Path, *, body: str = "// script\n") -> dict[str, Any]:
    script = root / "rules" / "joern" / "confirm.sc"
    script.parent.mkdir(parents=True)
    script.write_text(body, encoding="utf-8", newline="\n")
    return {
        "tool": "joern",
        "version": "v4.0.690",
        "script": {
            "path": "rules/joern/confirm.sc",
            "sha256": hashlib.sha256(body.encode()).hexdigest(),
        },
        "timeout_seconds": 600,
    }


def _joern(calls: list[list[str]], *, confirmed: list[int], parse: str = "completed"):
    def fake_invoke(argv, cwd, output_dir, name, timeout, env=None) -> ProcessRecord:
        command = [str(item) for item in argv]
        calls.append(command)
        if command[0] == "joern-parse":
            return {"status": parse, "exit_code": 0 if parse == "completed" else 1, "seconds": 1.0}
        params = dict(item.split("=", 1) for item in command if "=" in item)
        seeds = json.loads(Path(params["seedsFile"]).read_text(encoding="utf-8"))
        rows = [
            {
                "path": path,
                "line": line,
                "sink": sink,
                "status": "confirmed" if line in confirmed else "not_confirmed",
                "reason": "" if line in confirmed else "parameter",
            }
            for path, line, sink in seeds
        ]
        Path(params["outFile"]).write_text(json.dumps(rows), encoding="utf-8")
        return {"status": "completed", "exit_code": 0, "seconds": 2.0}

    return fake_invoke


def test_confirmed_calls_come_back_and_the_graph_is_not_kept(tmp_path: Path) -> None:
    source, output = tmp_path / "source", tmp_path / "out"
    source.mkdir()
    output.mkdir()
    calls: list[list[str]] = []
    record, confirmed = run_joern_confirm(
        source=source,
        output=output,
        repository_root=tmp_path,
        spec=_spec(tmp_path),
        seeds=SEEDS,
        invoke_fn=_joern(calls, confirmed=[4]),
    )
    assert record["status"] == "completed"
    assert record["raw_findings"] == 1
    assert record["seconds"] == 3.0
    assert confirmed == {("app.py", 4, "subprocess.check_output")}
    assert calls[0][:4] == ["joern-parse", str(source), "--language", "PYTHONSRC"]
    assert calls[1][:3] == ["joern", "--script", str(tmp_path / "rules" / "joern" / "confirm.sc")]
    assert json.loads((output / "joern-seeds.json").read_text(encoding="utf-8")) == [
        ["app.py", 4, "subprocess.check_output"],
        ["app.py", 9, "os.system"],
    ]
    assert (output / f"{JOERN_STEP}.json").is_file()
    assert not (output / "joern-work").exists()


def test_a_failed_graph_build_confirms_nothing_and_skips_the_script(tmp_path: Path) -> None:
    (tmp_path / "source").mkdir()
    (tmp_path / "out").mkdir()
    calls: list[list[str]] = []
    record, confirmed = run_joern_confirm(
        source=tmp_path / "source",
        output=tmp_path / "out",
        repository_root=tmp_path,
        spec=_spec(tmp_path),
        seeds=SEEDS,
        invoke_fn=_joern(calls, confirmed=[4], parse="failed"),
    )
    assert record["status"] == "failed"
    assert confirmed == set()
    assert len(calls) == 1


def test_a_script_that_leaves_no_result_confirms_nothing(tmp_path: Path) -> None:
    (tmp_path / "source").mkdir()
    (tmp_path / "out").mkdir()

    def silent(argv, cwd, output_dir, name, timeout, env=None) -> ProcessRecord:
        return {"status": "completed", "exit_code": 0, "seconds": 1.0}

    record, confirmed = run_joern_confirm(
        source=tmp_path / "source",
        output=tmp_path / "out",
        repository_root=tmp_path,
        spec=_spec(tmp_path),
        seeds=SEEDS,
        invoke_fn=silent,
    )
    assert record["status"] == "failed"
    assert "no result" in record["error"]
    assert confirmed == set()


def test_a_script_that_differs_from_its_pin_is_not_run(tmp_path: Path) -> None:
    (tmp_path / "source").mkdir()
    (tmp_path / "out").mkdir()
    spec = _spec(tmp_path)
    (tmp_path / "rules" / "joern" / "confirm.sc").write_text("// changed\n", encoding="utf-8")
    calls: list[list[str]] = []
    record, confirmed = run_joern_confirm(
        source=tmp_path / "source",
        output=tmp_path / "out",
        repository_root=tmp_path,
        spec=spec,
        seeds=SEEDS,
        invoke_fn=_joern(calls, confirmed=[4]),
    )
    assert record["status"] == "failed"
    assert "checksum" in record["error"]
    assert confirmed == set()
    assert calls == []


def test_without_seeds_joern_is_not_started(tmp_path: Path) -> None:
    (tmp_path / "source").mkdir()
    (tmp_path / "out").mkdir()
    calls: list[list[str]] = []
    record, confirmed = run_joern_confirm(
        source=tmp_path / "source",
        output=tmp_path / "out",
        repository_root=tmp_path,
        spec=_spec(tmp_path),
        seeds=[],
        invoke_fn=_joern(calls, confirmed=[]),
    )
    assert record == {"status": "completed", "raw_findings": 0, "seconds": 0.0}
    assert confirmed == set()
    assert calls == []


def test_a_path_another_file_ends_with_is_not_asked_about(tmp_path: Path) -> None:
    # The script would also take vendor/setup.py for the seed in setup.py, and tools/pkg/app.py
    # for the seed in pkg/app.py; only pkg/cli.py names one file.
    source, output = tmp_path / "source", tmp_path / "out"
    for name in ("setup.py", "vendor/setup.py", "pkg/app.py", "tools/pkg/app.py", "pkg/cli.py"):
        (source / name).parent.mkdir(parents=True, exist_ok=True)
        (source / name).write_text("", encoding="utf-8")
    output.mkdir()
    seeds = [("setup.py", 4, "os.system"), ("pkg/app.py", 4, "os.system")]
    clear = ("pkg/cli.py", 4, "os.system")
    assert ambiguous_paths(source, {"setup.py", "pkg/app.py", "pkg/cli.py", "vendor/setup.py"}) == {
        "setup.py",
        "pkg/app.py",
    }
    calls: list[list[str]] = []
    record, confirmed = run_joern_confirm(
        source=source,
        output=output,
        repository_root=tmp_path,
        spec=_spec(tmp_path),
        seeds=[*seeds, clear],
        invoke_fn=_joern(calls, confirmed=[4]),
    )
    assert json.loads((output / "joern-seeds.json").read_text(encoding="utf-8")) == [list(clear)]
    assert confirmed == {clear}
    assert record["raw_findings"] == 1
    # With nothing left to ask, Joern is not started and nothing is confirmed.
    calls.clear()
    record, confirmed = run_joern_confirm(
        source=source,
        output=output,
        repository_root=tmp_path,
        spec={},
        seeds=seeds,
        invoke_fn=_joern(calls, confirmed=[4]),
    )
    assert (record["status"], confirmed, calls) == ("completed", set(), [])


def test_the_installed_version_is_read_from_the_distribution(tmp_path: Path) -> None:
    binary = tmp_path / "joern-cli" / "joern"
    (binary.parent / "lib").mkdir(parents=True)
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    assert installed_version(binary) is None
    (binary.parent / "lib" / "io.joern.joern-cli-4.0.690.jar").write_bytes(b"")
    assert installed_version(binary) == "v4.0.690"
    # Two libraries that both claim to be the launcher's: the version is not known.
    (binary.parent / "lib" / "io.joern.joern-cli-4.0.1.jar").write_bytes(b"")
    assert installed_version(binary) is None


def test_a_result_for_a_call_that_was_not_asked_is_ignored(tmp_path: Path) -> None:
    (tmp_path / "source").mkdir()
    (tmp_path / "out").mkdir()

    def extra(argv, cwd, output_dir, name, timeout, env=None) -> ProcessRecord:
        command = [str(item) for item in argv]
        if command[0] == "joern":
            params = dict(item.split("=", 1) for item in command if "=" in item)
            rows = [
                {"path": "other.py", "line": 1, "sink": "os.system", "status": "confirmed"},
                {"path": "app.py", "line": 9, "sink": "os.system", "status": "confirmed"},
            ]
            Path(params["outFile"]).write_text(json.dumps(rows), encoding="utf-8")
        return {"status": "completed", "exit_code": 0, "seconds": 1.0}

    _, confirmed = run_joern_confirm(
        source=tmp_path / "source",
        output=tmp_path / "out",
        repository_root=tmp_path,
        spec=_spec(tmp_path),
        seeds=SEEDS,
        invoke_fn=extra,
    )
    assert confirmed == {("app.py", 9, "os.system")}
