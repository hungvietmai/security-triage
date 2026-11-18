"""Development run of the CWE-78 JavaScript evidence pack js-0.1 on the 84 npm sources.

Runs inside the worker image, with the repository mounted read-only at /repo, the cached
package archives of js-labels-v0.3 at /cache and a writable output folder at /out:

    docker run --rm -v <repo>:/repo:ro -v <repo>/artifacts/js-labels-v0.3/cache:/cache:ro \
        -v <repo>/artifacts/js-evidence-v0.4/dev:/out --entrypoint python \
        security-triage-worker:latest /repo/experiments/evaluation/js-evidence-v0.4/dev_run.py

For each source it unpacks the archive the v0.3 scan used (same SHA-256), applies the worker's
Semgrep target selection, runs the worker's sink locator, creates a CodeQL database with the
worker's flags and runs the pack's two queries on it with `run_codeql_evidence`. It records the
located calls and the locations both queries report. Nothing of the saved v0.3 exports or labels
is changed: this is development data, written apart under /out.
"""

import hashlib
import json
import os
import shutil
import sys
import tarfile
import tempfile
import time
from pathlib import Path, PurePosixPath

sys.path.insert(0, "/app")

from app.scanners.acquisition import list_source_files, load_source_texts, unpack  # noqa: E402
from app.scanners.codeql import run_codeql_evidence  # noqa: E402
from app.scanners.process import invoke  # noqa: E402
from app.scanners.semgrep import control_semgrep_targets, run_sink_locator  # noqa: E402
from app.triage.reconcile import _region  # noqa: E402
from app.triage.sinks_javascript import parse_javascript_sink_output  # noqa: E402

REPO = Path("/repo")
CACHE = Path("/cache")
OUT = Path("/out")
MATCHING = REPO / "experiments" / "evaluation" / "js-matching-v0.3"
PACK_SOURCE = REPO / "rules" / "codeql" / "command-injection-evidence-js-v0.1"
QUERIES = ["queries/shell_command_calls.ql", "queries/constant_or_numeric_command.ql"]
GUARD_QUERY = "diagnostics/guard_trips.ql"
SHELL_STRING = {"child_process.exec", "child_process.execSync"}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def corners(span):
    return [span["startLine"], span["startColumn"], span["endLine"], span["endColumn"]]


def archive_for(source):
    """The archive in the label cache, or in /cache2 (fetched by fetch_archives.py)."""
    name = source["package"].replace("/", "__")
    for folder in (CACHE, Path("/cache2")):
        if (folder / f"{name}@{source['version']}.tgz").is_file():
            return folder / f"{name}@{source['version']}.tgz"
    return CACHE / f"{name}@{source['version']}.tgz"


def run_source(source, pack, query_sha256, work):
    report = json.loads((MATCHING / "inputs" / source["id"] / "report.json").read_bytes())
    archive = archive_for(source)
    record = {"id": source["id"], "archive": archive.name}
    if not archive.is_file():
        return {**record, "status": "no_archive"}
    if sha256(archive) != report["snapshot"]["sha256"]:
        return {**record, "status": "archive_differs_from_scanned_snapshot"}
    with tarfile.open(archive, "r:gz") as bundle:
        first = bundle.next()
    if first is None:
        return {**record, "status": "empty_archive"}
    root = PurePosixPath(first.name).parts[0]
    tree = unpack(archive, work / "source", root, max_unpacked_bytes=512 * 2**20, max_files=100_000)
    output = work / "out"
    output.mkdir()
    control_semgrep_targets(tree, "worker-controlled-v1")
    files = list_source_files(tree)
    texts = load_source_texts(tree, files, "javascript")
    started = time.monotonic()
    locator, text = run_sink_locator(
        binary="semgrep", source=tree, output=output,
        rule=REPO / "experiments" / "locators" / "sink-locator-v1-javascript.yaml",
        jobs=1, timeout_seconds=600, invoke_fn=invoke,
    )
    sinks = parse_javascript_sink_output(text, texts) if locator["status"] == "completed" else []
    create = invoke(
        ["codeql", "database", "create", str(output / "codeql-db"), "--language=javascript",
         "--source-root", str(tree), "--build-mode=none", "--threads", "1", "--ram=2048"],
        tree, output, "codeql-create", 600,
    )
    steps = {"sink-locator": locator, "codeql-create": create}
    found = []
    if create["status"] == "completed":
        try:
            evidence, found, _ = run_codeql_evidence(
                binary="codeql", source=tree, output=output, snapshot_sha256=report["snapshot"]["sha256"],
                query_pack=pack, queries=QUERIES, expected_query_sha256=query_sha256,
                jobs=1, ram_mb=2048, timeout_seconds=600, invoke_fn=invoke,
                name="codeql-construction-evidence",
            )
            steps["codeql-construction-evidence"] = evidence
        except (OSError, RuntimeError, ValueError) as exc:
            steps["codeql-construction-evidence"] = {"status": "failed", "error": str(exc)}
        try:
            guard_record, guard, _ = run_codeql_evidence(
                binary="codeql", source=tree, output=output, snapshot_sha256=report["snapshot"]["sha256"],
                query_pack=pack, queries=[GUARD_QUERY], expected_query_sha256={GUARD_QUERY: sha256(pack / GUARD_QUERY)},
                jobs=1, ram_mb=2048, timeout_seconds=600, invoke_fn=invoke, name="codeql-guard-diagnostics",
            )
            steps["codeql-guard-diagnostics"] = guard_record
        except (OSError, RuntimeError, ValueError) as exc:
            steps["codeql-guard-diagnostics"] = {"status": "failed", "error": str(exc)}
    trips = []
    if create["status"] == "completed" and "guard" in locals():
        for finding in guard:
            span = _region(finding.get("reported_region"))
            trips.append([finding.get("reported_path"), span["startLine"] if span else None, finding.get("message")])
    locations = {"control": [], "evidence": []}
    for finding in found:
        span = _region(finding.get("reported_region"))
        rule = finding.get("rule_id")
        kind = "control" if rule == "st/cwe-78-js/shell-call" else "evidence" if rule == "st/cwe-78-js/constant-or-numeric" else None
        if kind and span is not None:
            locations[kind].append([finding.get("reported_path"), *corners(span)])
    return {
        **record,
        "status": "done",
        "snapshot_sha256": report["snapshot"]["sha256"],
        "seconds": round(time.monotonic() - started, 1),
        "steps": {name: {k: v for k, v in step.items() if k in ("status", "seconds", "raw_findings", "error")}
                  for name, step in steps.items()},
        "shell_string_sinks": [
            [sink["path"], *corners(sink["span"]), sink["sink_kind"]] for sink in sinks
            if sink["sink_kind"] in SHELL_STRING
        ],
        "locations": locations,
        "guard_trips": trips,
    }


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    pack = Path(tempfile.mkdtemp()) / "pack"
    shutil.copytree(PACK_SOURCE, pack)
    query_sha256 = {query: sha256(pack / query) for query in QUERIES}
    sources = json.loads((MATCHING / "sources.json").read_bytes())["sources"]
    only = set(sys.argv[1:])
    results = []
    for source in sources:
        if only and source["id"] not in only:
            continue
        work = Path(tempfile.mkdtemp())
        try:
            result = run_source(source, pack, query_sha256, work)
        except Exception as exc:  # recorded per source; one bad archive must not stop the run
            result = {"id": source["id"], "status": "error", "error": f"{type(exc).__name__}: {exc}"}
        finally:
            shutil.rmtree(work, ignore_errors=True)
        results.append(result)
        print(result["id"], result["status"], result.get("seconds"), flush=True)
    data = {"pack_query_sha256": query_sha256, "pack_files": {
        name: sha256(pack / name)
        for name in ("qlpack.yml", "codeql-pack.lock.yml", "CommandConstruction.qll", GUARD_QUERY)
    }, "sources": results}
    name = os.environ.get("OUT_NAME") or ("dev-run.json" if not only else "dev-run-subset.json")
    (OUT / name).write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
