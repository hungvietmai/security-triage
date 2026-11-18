"""Scan the development snapshots that hold CWE-22 JavaScript alerts once more, with multi-cwe-v0.8.

    python -I artifacts/cwe22js-eval/ghsa/run_scans_v08_dev.py

Development data only, never the held-out split. The cases are those whose multi-cwe-v0.7 scan in
runs-development/ has a unit of the family path-traversal-js (the only development snapshots where the
new member has anything to compare). Each snapshot is scanned once through the API with run_scans'
own scan_one, into runs-development-v08/<case>/<pre|post>/, so it can be compared with the stored
multi-cwe-v0.7 scan of the same pinned bytes (compare_dev_v08.py).
"""

import json
from pathlib import Path

import run_scans

HERE = Path(__file__).resolve().parent
PROFILE = "multi-cwe-v0.8"


def main():
    cases = {c["case"]: c for c in json.loads((HERE / "cases-development.json").read_bytes())["cases"]}
    chosen = sorted({
        folder.parent.name
        for folder in (HERE / "runs-development").glob("*/*")
        if (folder / "report.json").is_file()
        and any(c.get("analysis_family") == "path-traversal-js"
                for c in json.loads((folder / "report.json").read_bytes()).get("candidates", []))
    })
    project = run_scans.project_id("Danh gia CWE-22 JS development v0.8")
    runs = HERE / "runs-development-v08"
    runs.mkdir(exist_ok=True)
    for name in chosen:
        for role in ("pre", "post"):
            folder = runs / name / role
            if (folder / "manifest.json").exists():
                continue
            manifest = run_scans.scan_one(project, PROFILE, cases[name], role, cases[name]["snapshots"][role], folder)
            line = (f"{manifest['finished_at']} {name} {role} {manifest['scan_status']} "
                    f"pinned={manifest['pinned_bytes']} {manifest['error_message'] or ''}")
            with (runs / "run.log").open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(line + "\n")
            print(line, flush=True)


if __name__ == "__main__":
    main()
