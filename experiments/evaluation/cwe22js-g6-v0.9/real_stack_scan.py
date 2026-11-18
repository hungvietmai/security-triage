"""Scan GitHub snapshots through the running API with one profile, one scan at a time.

    python -I artifacts/cwe22js-eval/rule/real_stack_scan.py PROFILE OUT_JSON owner/repo@commit[,owner/repo@commit...]

Creates one project, posts one scan per snapshot, waits for each to finish (at most 2 h each), and writes the
scan IDs, statuses and the step records of the JavaScript CWE-22 passes to OUT_JSON.
"""

import json
import sys
import time
import urllib.request

API = "http://localhost:8000/api/v1"


def call(method, path, body=None):
    request = urllib.request.Request(API + path, data=None if body is None else json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"}, method=method)
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read())


def main(profile, out, sources):
    project = call("POST", "/projects", {"name": f"{profile} {time.strftime('%H%M%S')}"})
    rows = []
    for source in sources.split(","):
        owner_repo, commit = source.split("@")
        owner, repo = owner_repo.split("/")
        accepted = call("POST", f"/projects/{project['id']}/scans",
                        {"source": {"kind": "github", "owner": owner, "repo": repo, "commit": commit}, "profile": profile})
        deadline = time.monotonic() + 7200
        while (scan := call("GET", f"/scans/{accepted['scan_id']}"))["status"] in ("queued", "running"):
            if time.monotonic() > deadline:
                break
            time.sleep(10)
        rows.append({"source": source, "scan_id": accepted["scan_id"], "status": scan["status"],
                     "profile": scan["profile"], "error": scan.get("error_message")})
        print(source, scan["status"], flush=True)
        with open(out, "w", encoding="utf-8") as handle:
            json.dump(rows, handle, indent=1)


if __name__ == "__main__":
    main(*sys.argv[1:4])
