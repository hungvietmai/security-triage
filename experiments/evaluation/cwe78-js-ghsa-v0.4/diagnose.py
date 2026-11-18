"""Diagnostic pass of the evidence pack on the pinned held-out archives (pre-registered).

Runs inside the worker image, with the repository mounted read-only at /repo and this folder
writable at /work:

    docker run --rm -v <repo>:/repo:ro -v <repo>/artifacts/cwe78-js-eval/ghsa:/work \
        --entrypoint python security-triage-worker:latest /work/diagnose.py

For every snapshot of cases.json it does what experiments/evaluation/js-evidence-v0.4/dev_run.py
does for the development sources: unpack the pinned archive with the worker's unpack(), apply the
worker's Semgrep target selection, run the worker's sink locator, create a CodeQL database with
the worker's flags, run the pack's control and evidence queries and its guard diagnostics. It
records the located exec/execSync calls, the calls the control query examined, the proven calls
and every guard trip, so that "nothing proven" and "the guard gave up" can be told apart. It
decides nothing: the scan through the application is the measurement. Writes diagnostics.json.
"""

import hashlib
import json
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

sys.path.insert(0, "/app")

from app.scanners.acquisition import MAX_FILES, MAX_UNPACKED, list_source_files, load_source_texts, unpack  # noqa: E402
from app.scanners.codeql import run_codeql_evidence  # noqa: E402
from app.scanners.process import invoke  # noqa: E402
from app.scanners.semgrep import control_semgrep_targets, run_sink_locator  # noqa: E402
from app.triage.reconcile import _region  # noqa: E402
from app.triage.sinks_javascript import parse_javascript_sink_output  # noqa: E402

WORK = Path("/work")
PACK_SOURCE = Path("/repo/rules/codeql/command-injection-evidence-js-v0.1")
LOCATOR = Path("/repo/experiments/locators/sink-locator-v1-javascript.yaml")
QUERIES = ["queries/shell_command_calls.ql", "queries/constant_or_numeric_command.ql"]
GUARD = "diagnostics/guard_trips.ql"
SHELL_STRING = {"child_process.exec", "child_process.execSync"}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def corners(span):
    return [span["startLine"], span["startColumn"], span["endLine"], span["endColumn"]]


def one(snapshot, pack, work):
    archive = WORK / "archives" / snapshot["archive"]
    if sha(archive) != snapshot["sha256"]:
        return {"status": "archive_differs"}
    with tarfile.open(archive, "r:gz") as bundle:
        first = bundle.next()
    root = PurePosixPath(first.name).parts[0] if first else ""
    tree = unpack(archive, work / "source", root, max_unpacked_bytes=MAX_UNPACKED, max_files=MAX_FILES)
    output = work / "out"
    output.mkdir()
    control_semgrep_targets(tree, "worker-controlled-v1")
    texts = load_source_texts(tree, list_source_files(tree), "javascript")
    locator, text = run_sink_locator(binary="semgrep", source=tree, output=output, rule=LOCATOR, jobs=1,
                                     timeout_seconds=600, invoke_fn=invoke)
    sinks = parse_javascript_sink_output(text, texts) if locator["status"] == "completed" else []
    create = invoke(["codeql", "database", "create", str(output / "codeql-db"), "--language=javascript",
                     "--source-root", str(tree), "--build-mode=none", "--threads", "1", "--ram=2048"],
                    tree, output, "codeql-create", 600)
    record = {"status": "done", "locator": locator["status"], "codeql_create": create["status"],
              "shell_string_sinks": [[s["path"], *corners(s["span"])] for s in sinks if s["sink_kind"] in SHELL_STRING]}
    if create["status"] != "completed":
        return record
    for name, queries, key in (("codeql-construction-evidence", QUERIES, "evidence"),
                               ("codeql-guard-diagnostics", [GUARD], "guard")):
        try:
            step, found, _ = run_codeql_evidence(
                binary="codeql", source=tree, output=output, snapshot_sha256=snapshot["sha256"], query_pack=pack,
                queries=queries, expected_query_sha256={q: sha(pack / q) for q in queries}, jobs=1, ram_mb=2048,
                timeout_seconds=600, invoke_fn=invoke, name=name)
        except (OSError, RuntimeError, ValueError) as exc:
            record[key + "_step"] = {"status": "failed", "error": str(exc)}
            continue
        record[key + "_step"] = {k: step.get(k) for k in ("status", "seconds")}
        rows = []
        for finding in found:
            span = _region(finding.get("reported_region"))
            rows.append([finding.get("rule_id"), finding.get("reported_path"), *(corners(span) if span else []),
                         finding.get("message") if key == "guard" else None])
        record[key] = rows
    return record


def main():
    pack = Path(tempfile.mkdtemp()) / "pack"
    shutil.copytree(PACK_SOURCE, pack)
    cases = json.loads((WORK / "cases.json").read_bytes())["cases"]
    result = {"pack": {name: sha(pack / name) for name in
                       ("qlpack.yml", "codeql-pack.lock.yml", "CommandConstruction.qll", GUARD, *QUERIES)}, "snapshots": {}}
    for case in cases:
        for role in ("pre", "post"):
            work = Path(tempfile.mkdtemp())
            try:
                result["snapshots"][f"{case['case']}|{role}"] = one(case["snapshots"][role], pack, work)
            except Exception as exc:  # recorded per snapshot
                result["snapshots"][f"{case['case']}|{role}"] = {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
            finally:
                shutil.rmtree(work, ignore_errors=True)
            print(case["case"], role, result["snapshots"][f"{case['case']}|{role}"]["status"], flush=True)
    (WORK / "diagnostics.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
