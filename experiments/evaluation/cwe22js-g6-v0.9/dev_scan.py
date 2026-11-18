"""Development scans for the CWE-22 JavaScript filter rule: databases kept, full SARIF kept (worker image).

    docker run --rm -e SET=extra -v D:/security-triage:/repo:ro \
        -v D:/security-triage/artifacts/cwe22js-eval:/work \
        --entrypoint python security-triage-worker:latest /work/rule/dev_scan.py

SET names a development case list: `extra` (extra/cases-development.json), `upload`
(upload/cases-development.json) or `ghsa` (ghsa/cases-development.json, only the cases in ONLY, a
comma-separated list of case names). Development data only. For every snapshot: unpack the pinned archive
with the worker's unpack(), create a CodeQL database with the worker's flags, and analyze it with
Security/CWE-022/TaintedPath.ql and ZipSlip.ql of the installed standard pack through the worker's own
run_codeql_evidence, checking the pinned query hashes of path-traversal-js-v0.2. The unpacked tree, the
database and the SARIF stay under rule/dbs/<case>@<role>/ so evidence queries can be developed on them.
Nothing of the scanned code is run. Writes rule/dev-scan-<SET>.json.
"""

import hashlib
import json
import os
import shutil
import sys
import tarfile
import time
from pathlib import Path, PurePosixPath

sys.path.insert(0, "/app")

from app.scanners.acquisition import MAX_FILES, MAX_UNPACKED, unpack  # noqa: E402
from app.scanners.codeql import run_codeql_evidence  # noqa: E402
from app.scanners.process import invoke  # noqa: E402

WORK = Path("/work")
PACK = Path("/opt/codeql/qlpacks/codeql/javascript-queries/2.4.6")
MEMBER = Path("/repo/profiles/path-traversal-js-v0.2/javascript.json")


def one(archive, digest, folder, queries, expected):
    if hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
        return {"status": "archive_differs"}
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    with tarfile.open(archive, "r:gz") as bundle:
        first = bundle.next()
    root = PurePosixPath(first.name).parts[0] if first else ""
    tree = unpack(archive, folder / "source", root, max_unpacked_bytes=MAX_UNPACKED, max_files=MAX_FILES)
    output = folder / "out"
    output.mkdir()
    started = time.monotonic()
    create = invoke(["codeql", "database", "create", str(output / "codeql-db"), "--language=javascript",
                     "--source-root", str(tree), "--build-mode=none", "--threads", "1", "--ram=2048"],
                    tree, output, "codeql-create", int(os.environ.get("CREATE_TIMEOUT", "900")))
    record = {"status": "done", "tree": str(tree.relative_to(WORK)), "codeql_create": create["status"],
              "create_seconds": round(time.monotonic() - started, 1)}
    if create["status"] != "completed":
        return record
    started = time.monotonic()
    step, found, complete = run_codeql_evidence(
        binary="codeql", source=tree, output=output, snapshot_sha256=digest, query_pack=PACK,
        queries=queries, expected_query_sha256=expected, jobs=1, ram_mb=2048, timeout_seconds=900,
        invoke_fn=invoke, name="codeql-path-traversal")
    record.update({"analysis": step["status"], "complete": complete,
                   "analysis_seconds": round(time.monotonic() - started, 1)})
    record["alerts"] = [
        {"rule": f.get("rule_id"), "path": f.get("reported_path"),
         "region": [(f.get("reported_region") or {}).get(k) for k in ("startLine", "startColumn", "endLine", "endColumn")],
         "raw_result": f.get("raw_result")}
        for f in found
    ]
    return record


def main():
    name = os.environ["SET"]
    config = json.loads(MEMBER.read_bytes())
    queries, expected = config["codeql_queries"], config["codeql_query_sha256"]
    cases = json.loads((WORK / name / os.environ.get("CASES", "cases-development.json")).read_bytes())["cases"]
    only = {c for c in os.environ.get("ONLY", "").split(",") if c}
    if name == "ghsa":
        cases = [c for c in cases if c["case"] in only]
    target = WORK / "rule" / f"dev-scan-{name}{os.environ.get('SUFFIX', '')}.json"
    result = json.loads(target.read_bytes()) if target.exists() else {"queries": expected, "snapshots": {}}
    for case in cases:
        for role in case["snapshots"]:
            key = f"{case['case']}|{role}"
            if result["snapshots"].get(key, {}).get("status") == "done":
                continue
            snapshot = case["snapshots"][role]
            folder = WORK / "rule" / "dbs" / f"{case['case']}@{role}"
            try:
                entry = one(WORK / name / "archives" / snapshot["archive"], snapshot["sha256"], folder, queries, expected)
            except Exception as exc:  # recorded per snapshot
                entry = {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
            result["snapshots"][key] = entry
            print(key, entry["status"], entry.get("codeql_create"), entry.get("analysis"), len(entry.get("alerts", [])),
                  flush=True)
            target.write_bytes((json.dumps(result, indent=1) + "\n").encode())


if __name__ == "__main__":
    main()
