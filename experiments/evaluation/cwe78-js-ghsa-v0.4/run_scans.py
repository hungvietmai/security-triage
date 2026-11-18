"""Scan every snapshot of the CWE-78 held-out set once through the running application.

    python -I artifacts/cwe78-js-eval/ghsa/run_scans.py <profile>

For each case of cases.json, the pre-patch and the fix commit in that order, it requests one scan
through the public API (project "Danh gia CWE-78 JS giu lai"), waits for it, and saves what a user
can export: report.json and report.sarif, under runs/<case>/<pre|post>/, with a manifest that
records the scan status, the scanned archive's SHA-256 and whether it is the pinned one. A snapshot
that already has a manifest is never scanned again, and a scan ID saved before waiting is resumed,
never submitted twice. Nothing here reads labels.
"""

import hashlib
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
API = "http://localhost:8000/api/v1"
PROJECT_NAME = "Danh gia CWE-78 JS giu lai"
WAIT_SECONDS = 3 * 3600


def call(path, body=None):
    request = urllib.request.Request(
        API + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310 (local API)
            return json.load(response)
    except urllib.error.HTTPError as error:
        raise SystemExit(f"HTTP {error.code} for {path}: {error.read().decode()[:600]}") from None


def project_id():
    found = call(f"/projects?q={urllib.parse.quote(PROJECT_NAME)}&limit=1")["items"]
    return found[0]["id"] if found else call("/projects", {"name": PROJECT_NAME})["id"]


def scan_one(project, profile, case, role, snapshot, folder):
    owner, repo = case["repository"].split("/")
    source = {"kind": "github", "owner": owner, "repo": repo, "commit": snapshot["commit"]}
    started = datetime.now(UTC).isoformat(timespec="seconds")
    folder.mkdir(parents=True, exist_ok=True)
    pending = folder / "scan-id.txt"
    if pending.is_file():
        # A scan was submitted by an earlier run that stopped while waiting: never submit twice.
        scan_id, started = pending.read_text(encoding="utf-8").split()
    else:
        accepted = call(f"/projects/{project}/scans", {"source": source, "profile": profile})
        scan_id = accepted["scan_id"]
        pending.write_text(f"{scan_id} {started}\n", encoding="utf-8")
    deadline = time.monotonic() + WAIT_SECONDS
    while (scan := call(f"/scans/{scan_id}"))["status"] in {"queued", "running"}:
        if time.monotonic() > deadline:
            raise SystemExit(f"scan {scan_id} still {scan['status']} after {WAIT_SECONDS} s")
        time.sleep(10)
    files = {}
    for name, path in (("report.json", "report"), ("report.sarif", "report.sarif")):
        data = (json.dumps(call(f"/scans/{scan_id}/{path}"), indent=2, ensure_ascii=False) + "\n").encode()
        (folder / name).write_bytes(data)
        files[name] = hashlib.sha256(data).hexdigest()
    report = json.loads((folder / "report.json").read_bytes())
    scanned = (report.get("snapshot") or {}).get("sha256")
    manifest = {
        "case": case["case"], "role": role, "source": source, "profile": profile, "scan_id": scan_id,
        "started_at": started, "finished_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "scan_status": scan["status"], "error_message": scan.get("error_message"),
        "scanned_sha256": scanned, "pinned_sha256": snapshot["sha256"],
        "profile_sha256": report.get("profile_sha256"),
        "pinned_bytes": scanned == snapshot["sha256"], "files": files,
    }
    (folder / "manifest.json").write_bytes((json.dumps(manifest, indent=2) + "\n").encode())
    return manifest


def main(profile):
    cases = json.loads((HERE / "cases.json").read_bytes())["cases"]
    project = project_id()
    log = HERE / "runs" / "run.log"
    log.parent.mkdir(exist_ok=True)
    for case in cases:
        for role in ("pre", "post"):
            folder = HERE / "runs" / case["case"] / role
            if (folder / "manifest.json").exists():
                continue
            manifest = scan_one(project, profile, case, role, case["snapshots"][role], folder)
            line = (f"{manifest['finished_at']} {case['case']} {role} {manifest['scan_status']} "
                    f"pinned={manifest['pinned_bytes']} {manifest['error_message'] or ''}")
            with log.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(line + "\n")
            print(line, flush=True)


if __name__ == "__main__":
    main(sys.argv[1])
