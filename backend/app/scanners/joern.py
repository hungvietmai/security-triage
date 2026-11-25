"""Joern as the second source of the constant-origin proof (rule G9).

The project's proof that a located call runs a command built from constants filters nothing on its
own. This adapter asks Joern about the same calls: it builds Joern's code property graph of the
source (parsing only, the source is never run), runs the pinned confirmation script with the proven
calls as seeds, and returns the calls Joern confirmed on its own. Anything that goes wrong (Joern
missing from the image, a script that differs from its pin, a timeout, no result) gives a failed
step and no confirmation, so every candidate is kept.

Joern is installed apart from the other scanners (`tools/joern/`); an image without it produces a
failed step. Script: `rules/joern/const-origin-v0.1/confirm.sc`.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from app.scanners.process import InvokeCallable, ProcessRecord, invoke
from app.scanners.provenance import pinned_file

JOERN_STEP = "joern-confirm"
JOERN_PARSE_STEP = "joern-parse"
Seed = tuple[str, int, str]


def installed_version(binary: str | Path) -> str | None:
    """The version of the Joern distribution that holds `binary`, as its release tag ("v4.0.690").

    Joern's launchers print no version, so it is read from the distribution's own library:
    `lib/io.joern.joern-cli-<version>.jar`. None when exactly one such file cannot be found.
    """
    jars = list((Path(binary).resolve().parent / "lib").glob("io.joern.joern-cli-*.jar"))
    if len(jars) != 1:
        return None
    return "v" + jars[0].stem.removeprefix("io.joern.joern-cli-")


def ambiguous_paths(source: Path, paths: set[str]) -> set[str]:
    """The seed paths the script could also find in another file of `source`.

    The script takes a file whose name is the seed's path or ends with "/" + path, so a seed in
    `setup.py` matches `vendor/setup.py` too. Were Joern unable to read the first file, a call of
    the same name on the same line of the second would be confirmed in its place. Such paths are
    not asked about, and their calls are kept.
    """
    found: set[str] = set()
    for folder, _, names in source.walk():
        parts = folder.relative_to(source).parts
        for name in names:
            # Every proper suffix of the file's path: the names the script would match it under.
            for start in range(1, len(parts) + 1):
                suffix = "/".join((*parts[start:], name))
                if suffix in paths:
                    found.add(suffix)
    return found


def run_joern_confirm(
    *,
    source: Path,
    output: Path,
    repository_root: Path,
    spec: Mapping[str, Any],
    seeds: Sequence[Seed],
    invoke_fn: InvokeCallable = invoke,
) -> tuple[ProcessRecord, set[Seed]]:
    """Ask Joern to confirm `seeds` (path, first line of the call, sink kind).

    `spec` is a profile's `second_source` block: {tool, version, script: {path, sha256},
    timeout_seconds}. Returns the step record and the seeds Joern confirmed; a record whose status
    is not "completed" always comes with an empty set. A seed whose path another file of `source`
    ends with is not asked about (`ambiguous_paths`), so it is never confirmed.
    """
    unclear = ambiguous_paths(source, {path for path, _, _ in seeds})
    wanted = sorted({seed for seed in seeds if seed[0] not in unclear})
    if not wanted:
        return {"status": "completed", "raw_findings": 0, "seconds": 0.0}, set()
    try:
        script = pinned_file(spec["script"], repository_root)
    except ValueError as exc:
        return {"status": "failed", "error": str(exc)}, set()
    timeout = float(spec["timeout_seconds"])
    seeds_file = output / "joern-seeds.json"
    seeds_file.write_text(json.dumps([list(seed) for seed in wanted]), encoding="utf-8")
    result_file = output / f"{JOERN_STEP}.json"
    result_file.unlink(missing_ok=True)
    # Joern writes its graph and a workspace next to it; neither is a scan artifact.
    work = output / "joern-work"
    work.mkdir(exist_ok=True)
    try:
        graph = work / "cpg.bin"
        parse = invoke_fn(
            ["joern-parse", source, "--language", "PYTHONSRC", "-o", graph],
            work,
            output,
            JOERN_PARSE_STEP,
            timeout,
        )
        seconds = float(parse.get("seconds", 0.0))
        if parse["status"] != "completed":
            return {
                "status": "failed",
                "error": f"joern-parse: {parse.get('error') or parse['status']}",
                "seconds": seconds,
            }, set()
        run = invoke_fn(
            [
                "joern",
                "--script",
                script,
                "--param",
                f"cpgFile={graph}",
                "--param",
                f"seedsFile={seeds_file}",
                "--param",
                f"outFile={result_file}",
            ],
            work,
            output,
            JOERN_STEP,
            timeout,
        )
        seconds += float(run.get("seconds", 0.0))
        if run["status"] != "completed":
            return {
                "status": "failed",
                "error": f"joern: {run.get('error') or run['status']}",
                "seconds": seconds,
            }, set()
        try:
            rows = json.loads(result_file.read_text(encoding="utf-8"))
            confirmed = {
                (str(row["path"]), int(row["line"]), str(row["sink"]))
                for row in rows
                if row.get("status") == "confirmed"
            } & set(wanted)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return {
                "status": "failed",
                "error": "joern left no result that can be read",
                "seconds": seconds,
            }, set()
        return {
            "status": "completed",
            "raw_findings": len(confirmed),
            "seconds": round(seconds, 4),
        }, confirmed
    finally:
        shutil.rmtree(work, ignore_errors=True)
