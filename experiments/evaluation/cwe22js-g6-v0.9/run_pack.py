"""Run the CWE-22 JavaScript evidence pack on the kept development databases (worker image).

    docker run --rm -e DBS=<name,...|all> -e OUT=<folder> -v D:/security-triage:/repo:ro \
        -v D:/security-triage/artifacts/cwe22js-eval:/work --entrypoint python \
        security-triage-worker:latest /work/rule/run_pack.py

Copies rules/codeql/path-traversal-evidence-js-v0.1 to /tmp/pack (the database folder is read-write, the
repository is not), compiles it once, then analyzes each database under rule/dbs/<name>/out/codeql-db with
the control and the evidence query. Writes <OUT>/<name>.sarif and <OUT>/summary.json: for every database
the control and evidence results by place, and the time taken. Nothing of the scanned code is run.
"""

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

WORK = Path("/work")
PACK_SOURCE = Path("/repo/rules/codeql/path-traversal-evidence-js-v0.1")
PACK = Path("/tmp/pack")
QUERIES = ["queries/path_injection_sinks.ql", "queries/server_chosen_path.ql"]


def main():
    out = WORK / os.environ.get("OUT", "rule/evidence-dev")
    out.mkdir(parents=True, exist_ok=True)
    if PACK.exists():
        shutil.rmtree(PACK)
    shutil.copytree(PACK_SOURCE, PACK, ignore=shutil.ignore_patterns("tests"))
    compiled = subprocess.run(["codeql", "query", "compile", "--threads=2", *[str(PACK / q) for q in QUERIES]],
                              capture_output=True, text=True, encoding="utf-8")
    if compiled.returncode != 0:
        print(compiled.stdout[-6000:], compiled.stderr[-6000:])
        raise SystemExit("compile failed")
    names = os.environ.get("DBS", "all")
    folders = sorted(p for p in (WORK / "rule" / "dbs").iterdir() if (p / "out" / "codeql-db").is_dir())
    if names != "all":
        wanted = set(names.split(","))
        folders = [p for p in folders if p.name in wanted]
    summary = {}
    for folder in folders:
        sarif = out / f"{folder.name}.sarif"
        started = time.monotonic()
        done = subprocess.run(["codeql", "database", "analyze", str(folder / "out" / "codeql-db"),
                               *[str(PACK / q) for q in QUERIES], "--format=sarif-latest", "--output", str(sarif),
                               "--rerun", "--threads=1", "--ram=2048"],
                              capture_output=True, text=True, encoding="utf-8")
        entry = {"returncode": done.returncode, "seconds": round(time.monotonic() - started, 1)}
        if done.returncode == 0:
            data = json.loads(sarif.read_text(encoding="utf-8"))
            rows = []
            for run in data["runs"]:
                for r in run.get("results", []):
                    loc = r["locations"][0]["physicalLocation"]
                    reg = loc["region"]
                    rows.append([r["ruleId"], loc["artifactLocation"]["uri"], reg.get("startLine"),
                                 reg.get("startColumn"), reg.get("endLine", reg.get("startLine")),
                                 reg.get("endColumn"), r["message"]["text"][:300]])
            entry["results"] = rows
        else:
            entry["error"] = (done.stderr or done.stdout)[-3000:]
        summary[folder.name] = entry
        print(folder.name, entry["returncode"], entry["seconds"], len(entry.get("results", [])), flush=True)
        (out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
