"""Configuration V: scan each snapshot once through the running API with multi-cwe-v0.9.

    python -X utf8 -I artifacts/cwe1471-eval/tools/run_v09.py OUT_DIR PROFILE owner/repo@commit=role[,...]

For each snapshot: scan.json, report.json, report.sarif, units.json (every unit of every family, with detail) and
runs.json (status and seconds of every tool run, from the database). Never reruns a snapshot whose scan.json exists.
"""

import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

API = "http://localhost:8000/api/v1"


def call(method, path, body=None, raw=False):
    request = urllib.request.Request(API + path, data=None if body is None else json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"}, method=method)
    with urllib.request.urlopen(request, timeout=120) as response:
        data = response.read()
    return data if raw else json.loads(data)


def runs_of(scan_id):
    query = ("select tool, language, status, coalesce(config->>'seconds', '') from tool_runs "
             f"where scan_id = '{scan_id}' order by language, tool")
    done = subprocess.run(["docker", "compose", "exec", "-T", "postgres", "sh", "-c",
                           f'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -F "|" -c "{query}"'],
                          capture_output=True, text=True, encoding="utf-8", check=True)
    rows = []
    for line in done.stdout.splitlines():
        tool, language, status, seconds = line.split("|")
        rows.append({"tool": tool, "language": language, "status": status,
                     "seconds": float(seconds) if seconds else None})
    return rows


def main(out_dir, profile, sources):
    out = Path(out_dir)
    project = call("POST", "/projects", {"name": f"CWE-1471 pilot {profile} {time.strftime('%Y%m%d-%H%M%S')}"})
    for item in sources.split(","):
        source, role = item.split("=")
        folder = out / role
        if (folder / "scan.json").exists():
            print(role, "already scanned, not rerun")
            continue
        folder.mkdir(parents=True, exist_ok=True)
        owner_repo, commit = source.split("@")
        owner, repo = owner_repo.split("/")
        started = time.monotonic()
        scan_id = call("POST", f"/projects/{project['id']}/scans", {
            "source": {"kind": "github", "owner": owner, "repo": repo, "commit": commit}, "profile": profile,
        })["scan_id"]
        deadline = time.monotonic() + 4 * 3600
        while (scan := call("GET", f"/scans/{scan_id}"))["status"] in ("queued", "running"):
            if time.monotonic() > deadline:
                break
            time.sleep(10)
        scan["wall_seconds"] = round(time.monotonic() - started, 1)
        (folder / "scan.json").write_text(json.dumps(scan, indent=1), encoding="utf-8")
        if scan["status"] in ("completed", "partial"):
            (folder / "report.json").write_bytes(call("GET", f"/scans/{scan_id}/report", raw=True))
            (folder / "report.sarif").write_bytes(call("GET", f"/scans/{scan_id}/report.sarif", raw=True))
            units, offset = [], 0
            while True:
                page = call("GET", f"/scans/{scan_id}/units?limit=100&offset={offset}")
                units += [call("GET", f"/scans/{scan_id}/units/{u['id']}") for u in page["items"]]
                offset += len(page["items"])
                if not page["items"] or offset >= page.get("total", offset):
                    break
            (folder / "units.json").write_text(json.dumps(units, indent=1), encoding="utf-8")
        (folder / "runs.json").write_text(json.dumps(runs_of(scan_id), indent=1), encoding="utf-8")
        print(role, scan["status"], scan["wall_seconds"], flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
