"""Run the two pinned CWE-22 JavaScript queries alone on the development snapshots (worker image).

    docker run --rm -e PART=0/3 -v <repo>:/repo:ro -v <repo>/artifacts/cwe22js-eval:/work \
        --entrypoint python security-triage-worker:latest /work/dev/dev_run.py

Development data only (cases-development.json). For every snapshot: unpack the pinned archive with
the worker's unpack(), create a CodeQL database with the worker's flags and analyze it with
Security/CWE-022/TaintedPath.ql and ZipSlip.ql of the installed standard pack through the worker's
own run_codeql_evidence (the function the member pass uses), checking the pinned query hashes.
Records every alert with its rule, place, message and the source of its first data-flow path.
Nothing of the scanned code is run. Writes dev/dev-run-<part>.json.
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

from app.scanners.acquisition import MAX_FILES, MAX_UNPACKED, unpack  # noqa: E402
from app.scanners.codeql import run_codeql_evidence  # noqa: E402
from app.scanners.process import invoke  # noqa: E402

WORK = Path("/work")
PACK = Path("/opt/codeql/qlpacks/codeql/javascript-queries/2.4.6")
MEMBER = Path("/repo/profiles/path-traversal-js-v0.1/javascript.json")


def first_source(result):
    for flow in result.get("codeFlows") or []:
        for thread in flow.get("threadFlows") or []:
            locations = thread.get("locations") or []
            if locations:
                physical = locations[0]["location"]["physicalLocation"]
                region = physical.get("region", {})
                return [physical["artifactLocation"]["uri"], region.get("startLine"),
                        locations[0]["location"].get("message", {}).get("text"), len(locations)]
    return None


def one(snapshot, queries, expected, work):
    archive = WORK / "ghsa" / "archives" / snapshot["archive"]
    if hashlib.sha256(archive.read_bytes()).hexdigest() != snapshot["sha256"]:
        return {"status": "archive_differs"}
    with tarfile.open(archive, "r:gz") as bundle:
        first = bundle.next()
    root = PurePosixPath(first.name).parts[0] if first else ""
    tree = unpack(archive, work / "source", root, max_unpacked_bytes=MAX_UNPACKED, max_files=MAX_FILES)
    output = work / "out"
    output.mkdir()
    started = time.monotonic()
    create = invoke(["codeql", "database", "create", str(output / "codeql-db"), "--language=javascript",
                     "--source-root", str(tree), "--build-mode=none", "--threads", "1", "--ram=2048"],
                    tree, output, "codeql-create", 600)
    record = {"status": "done", "codeql_create": create["status"],
              "create_seconds": round(time.monotonic() - started, 1)}
    if create["status"] != "completed":
        return record
    started = time.monotonic()
    step, found, complete = run_codeql_evidence(
        binary="codeql", source=tree, output=output, snapshot_sha256=snapshot["sha256"], query_pack=PACK,
        queries=queries, expected_query_sha256=expected, jobs=1, ram_mb=2048, timeout_seconds=600,
        invoke_fn=invoke, name="codeql-path-traversal-js")
    record.update({"analysis": step["status"], "complete": complete,
                   "analysis_seconds": round(time.monotonic() - started, 1)})
    alerts = []
    for finding in found:
        region = finding.get("reported_region") or {}
        result = finding.get("raw_result") or {}
        alerts.append({
            "rule": finding.get("rule_id"), "path": finding.get("reported_path"),
            "region": [region.get("startLine"), region.get("startColumn"), region.get("endLine"),
                       region.get("endColumn")],
            "message": (result.get("message") or {}).get("text"),
            "source": first_source(result),
        })
    record["alerts"] = alerts
    return record


def main():
    part, parts = (int(x) for x in os.environ.get("PART", "0/1").split("/"))
    config = json.loads(MEMBER.read_bytes())
    queries, expected = config["codeql_queries"], config["codeql_query_sha256"]
    cases = json.loads((WORK / "ghsa" / "cases-development.json").read_bytes())["cases"]
    target = WORK / "dev" / f"dev-run-{part}.json"
    # Written after every snapshot, and resumed: a container that dies keeps what it finished.
    result = json.loads(target.read_bytes()) if target.exists() else {"queries": expected, "snapshots": {}}
    for index, case in enumerate(cases):
        if index % parts != part:
            continue
        for role in ("pre", "post"):
            if f"{case['case']}|{role}" in result["snapshots"]:
                continue
            work = Path(tempfile.mkdtemp())
            try:
                result["snapshots"][f"{case['case']}|{role}"] = one(case["snapshots"][role], queries, expected, work)
            except Exception as exc:  # recorded per snapshot
                result["snapshots"][f"{case['case']}|{role}"] = {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
            finally:
                shutil.rmtree(work, ignore_errors=True)
            entry = result["snapshots"][f"{case['case']}|{role}"]
            print(case["case"], role, entry["status"], len(entry.get("alerts", [])), flush=True)
            target.write_bytes((json.dumps(result, indent=1) + "\n").encode())


if __name__ == "__main__":
    main()
