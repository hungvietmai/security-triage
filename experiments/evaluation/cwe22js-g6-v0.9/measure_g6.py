"""Scan the snapshots of one measured set with multi-cwe-v0.9 through the running API, one scan at a time.

    python -I artifacts/cwe22js-eval/rule/measure_g6.py CASES_JSON OUT_DIR [ROLE,ROLE]

For every case and snapshot role of CASES_JSON (both `pre` and `post`, or `head`), posts one GitHub scan with
profile multi-cwe-v0.9, waits for it (at most 2 h), and stores under OUT_DIR/<case>/<role>/: scan.json (the
scan read), report.json, report.sarif (the exports), units.json (every CWE-22 unit with its decision and evidence,
as the unit read gives it), and manifest.json with the scan's status, the snapshot
hash the API recorded against the case's pinned archive hash, the worker's step records of the JavaScript
CWE-22 passes and the wall time. Resumes: a snapshot with a manifest is not scanned again. Nothing of the
scanned source is run. Never runs two scans at once.
"""

import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

API = "http://localhost:8000/api/v1"
PROFILE = "multi-cwe-v0.9"
PASSES = ("codeql-path-traversal", "codeql-evidence-path-traversal")


def call(method, path, body=None, raw=False):
    request = urllib.request.Request(API + path, data=None if body is None else json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"}, method=method)
    with urllib.request.urlopen(request, timeout=120) as response:
        data = response.read()
    return data if raw else json.loads(data)


def seconds_of(scan_id):
    """Status and seconds of every JavaScript tool run of a scan, from the database (the API does not expose
    the seconds)."""
    query = ("select tool, status, coalesce(config->>'seconds', '') from tool_runs "
             f"where scan_id = '{scan_id}' and language = 'javascript' order by tool")
    done = subprocess.run(["docker", "compose", "exec", "-T", "postgres", "sh", "-c",
                           f'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -F "|" -c "{query}"'],
                          capture_output=True, text=True, encoding="utf-8", check=True)
    rows = {}
    for line in done.stdout.splitlines():
        tool, status, seconds = line.split("|")
        rows[tool] = {"status": status, "seconds": float(seconds) if seconds else None}
    return rows


def main(cases_json, out_dir, roles=None):
    cases = json.loads(Path(cases_json).read_text(encoding="utf-8"))["cases"]
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    project = call("POST", "/projects", {"name": f"G6 measurement {out.name} {time.strftime('%Y%m%d-%H%M%S')}"})
    for case in cases:
        owner, repo = case["repository"].split("/")
        for role, snapshot in case["snapshots"].items():
            if roles and role not in roles:
                continue
            folder = out / case["case"] / role
            if (folder / "manifest.json").exists():
                continue
            folder.mkdir(parents=True, exist_ok=True)
            started = time.monotonic()
            earlier = folder / "scan.json"
            if earlier.exists():
                # A scan that finished before the outputs were written: read it again, do not scan twice.
                scan_id = json.loads(earlier.read_text(encoding="utf-8"))["id"]
            else:
                scan_id = call("POST", f"/projects/{project['id']}/scans", {
                    "source": {"kind": "github", "owner": owner, "repo": repo, "commit": snapshot["commit"]},
                    "profile": PROFILE})["scan_id"]
            deadline = started + 7200
            while (scan := call("GET", f"/scans/{scan_id}"))["status"] in ("queued", "running"):
                if time.monotonic() > deadline:
                    break
                time.sleep(10)
            from datetime import datetime

            def at(value):
                return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None

            begun, ended = at(scan.get("started_at")), at(scan.get("finished_at"))
            manifest = {"case": case["case"], "role": role, "commit": snapshot["commit"], "scan_id": scan["id"],
                        "scan_seconds": round((ended - begun).total_seconds(), 1) if begun and ended else None,
                        "scan_status": scan["status"], "error": scan.get("error_message"),
                        "wall_seconds": round(time.monotonic() - started, 1),
                        "pinned_sha256": snapshot["sha256"]}
            (folder / "scan.json").write_text(json.dumps(scan, indent=1), encoding="utf-8")
            if scan["status"] in ("completed", "partial"):
                (folder / "report.json").write_bytes(call("GET", f"/scans/{scan['id']}/report", raw=True))
                (folder / "report.sarif").write_bytes(call("GET", f"/scans/{scan['id']}/report.sarif", raw=True))
                units, offset = [], 0
                while True:
                    page = call("GET", f"/scans/{scan['id']}/units?family=path-traversal&limit=100&offset={offset}")
                    units += [call("GET", f"/scans/{scan['id']}/units/{u['id']}") for u in page["items"]]
                    offset += len(page["items"])
                    if not page["items"] or offset >= page["total"]:
                        break
                (folder / "units.json").write_text(json.dumps(units, indent=1, ensure_ascii=False), encoding="utf-8")
            snapshot_read = scan.get("snapshot") or {}
            manifest["snapshot_sha256"] = snapshot_read.get("sha256")
            manifest["pinned_bytes"] = manifest["snapshot_sha256"] == snapshot["sha256"]
            runs = seconds_of(scan["id"])
            manifest["steps"] = {name: runs.get(name) for name in PASSES}
            manifest["javascript_tool_runs"] = runs
            (folder / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
            print(case["case"], role, scan["status"], manifest["pinned_bytes"], manifest["steps"], flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3].split(",") if len(sys.argv) > 3 else None)
