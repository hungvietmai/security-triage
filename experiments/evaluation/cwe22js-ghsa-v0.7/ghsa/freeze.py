"""Second freeze of the CWE-22 JavaScript study, before any held-out packet, label or scan.

    python -I artifacts/cwe22js-eval/ghsa/freeze.py write    # once
    python -I artifacts/cwe22js-eval/ghsa/freeze.py check    # before scoring: nothing changed

Records in FREEZE.json, with the UTC time: the SHA-256 of the protocol, the labeling guide and every
script of this folder that the measurement uses; of the composite manifest multi-cwe-v0.7, its members'
manifests and every file they pin; of the two standard queries in the worker image; a Git tree of the
application's source as it is on disk (made with a temporary index, nothing committed); and the image
IDs of the running worker and API containers.
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OWN = ["PROTOCOL-INVENTORY.md", "PROTOCOL-CWE22-JS.md", "LABELING.md", "fetch_advisories.py", "inventory.py",
       "build_cases.py", "make_site_packets.py", "run_scans.py", "make_unit_packets.py", "merge_labels.py",
       "score.py", "freeze.py", "freeze_inventory.py", "cases-held_out.json"]
COMPOSITE = "profiles/multi-cwe-v0.7/profile.json"
SOURCE_PATHS = ["backend/app", "profiles", "rules", "experiments/locators", "tools"]
RECORD = HERE / "FREEZE.json"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def profile_files():
    composite = json.loads((ROOT / COMPOSITE).read_bytes())
    files = {COMPOSITE: sha(ROOT / COMPOSITE)}
    for rel in composite["files"]:
        files[rel] = sha(ROOT / rel)
        if rel.endswith("profile.json"):
            for pinned in json.loads((ROOT / rel).read_bytes()).get("files", {}):
                files[pinned] = sha(ROOT / pinned)
    return dict(sorted(files.items()))


def tree():
    index = Path(tempfile.mkdtemp()) / "index"
    env = {**os.environ, "GIT_INDEX_FILE": str(index)}
    subprocess.run(["git", "-C", str(ROOT), "read-tree", "--empty"], env=env, check=True)
    subprocess.run(["git", "-C", str(ROOT), "add", "-A", "--", *SOURCE_PATHS], env=env, check=True, capture_output=True)
    return subprocess.run(["git", "-C", str(ROOT), "write-tree"], env=env, check=True, capture_output=True,
                          text=True, encoding="utf-8").stdout.strip()


def image(container):
    return subprocess.run(["docker", "inspect", "-f", "{{.Image}}", container], capture_output=True, text=True,
                          encoding="utf-8", check=True).stdout.strip()


def queries():
    out = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "sh", image("security-triage-worker-1"), "-c",
         "cd /opt/codeql/qlpacks/codeql/javascript-queries/2.4.6 && sha256sum Security/CWE-022/TaintedPath.ql "
         "Security/CWE-022/ZipSlip.ql"], capture_output=True, text=True, encoding="utf-8", check=True,
        env={**os.environ, "MSYS_NO_PATHCONV": "1"}).stdout
    return dict(line.split()[::-1] for line in out.splitlines())


def snapshot_of_state():
    return {"own_files": {name: sha(HERE / name) for name in OWN}, "profile_files": profile_files(),
            "standard_queries": queries(), "source": {"head": subprocess.run(
                ["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, encoding="utf-8",
                check=True).stdout.strip(), "tree_of_working_files": tree(), "paths": SOURCE_PATHS},
            "images": {"worker": image("security-triage-worker-1"), "api": image("security-triage-api-1")}}


def main(mode):
    if mode == "write":
        if RECORD.exists() or (HERE / "runs-held_out").exists() or (HERE / "labels" / "sites-held_out-1-1.json").exists():
            raise SystemExit("already frozen, or held-out work already started")
        record = {"frozen_at": datetime.now(UTC).isoformat(timespec="seconds"), **snapshot_of_state()}
        RECORD.write_bytes((json.dumps(record, indent=1) + "\n").encode())
        print(record["frozen_at"], record["source"]["tree_of_working_files"])
    else:
        record = json.loads(RECORD.read_bytes())
        now = snapshot_of_state()
        changed = [key for key in ("own_files", "profile_files", "standard_queries") if record[key] != now[key]]
        changed += [f"source.{k}" for k in ("tree_of_working_files",) if record["source"][k] != now["source"][k]]
        changed += [f"images.{k}" for k in ("worker", "api") if record["images"][k] != now["images"][k]]
        print("changed: " + ", ".join(changed) if changed else "unchanged")
        raise SystemExit(1 if changed else 0)


if __name__ == "__main__":
    main(sys.argv[1])
