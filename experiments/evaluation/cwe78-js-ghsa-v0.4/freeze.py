"""Freeze everything that decides the CWE-78 held-out result, before any snapshot is scanned.

    python -I artifacts/cwe78-js-eval/ghsa/freeze.py write    # once, before the scans
    python -I artifacts/cwe78-js-eval/ghsa/freeze.py check    # before scoring: nothing changed

Records in FREEZE.json, with the UTC time:
- the SHA-256 of the protocol, the labeling guide and every script of this folder;
- the SHA-256 of every file the profile command-injection-v0.4 pins (its manifest's `files`), the
  manifest itself, and the evidence pack's files;
- a Git tree of the application's source as it is on disk (backend/app, profiles, rules,
  experiments/locators, tools), made with a temporary index so that nothing is committed;
- the image IDs of the running worker and API containers.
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
OWN = ["PROTOCOL-CWE78-JS.md", "LABELING.md", "fetch_advisories.py", "inventory.py", "build_cases.py",
       "make_site_packets.py", "run_scans.py", "diagnose.py", "locate_spans.py", "make_candidate_packets.py",
       "merge_labels.py", "score.py", "freeze.py"]
PACK = "rules/codeql/command-injection-evidence-js-v0.1"
PACK_EXTRA = ["diagnostics/guard_trips.ql", "tests/check.py"]
PROFILE = "profiles/command-injection-v0.4/profile.json"
TREE_PATHS = ["backend/app", "profiles", "rules", "experiments/locators", "tools"]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_tree():
    index = Path(tempfile.mkdtemp()) / "index"
    env = {**os.environ, "GIT_INDEX_FILE": str(index)}
    subprocess.run(["git", "-C", str(ROOT), "read-tree", "--empty"], env=env, check=True)
    subprocess.run(["git", "-C", str(ROOT), "add", "-A", "--", *TREE_PATHS], env=env, check=True,
                   capture_output=True)
    tree = subprocess.run(["git", "-C", str(ROOT), "write-tree"], env=env, check=True,
                          capture_output=True, text=True).stdout.strip()
    head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], check=True, capture_output=True,
                          text=True).stdout.strip()
    return {"head": head, "tree_of_working_files": tree, "paths": TREE_PATHS}


def images():
    found = {}
    for service in ("worker", "api"):
        done = subprocess.run(["docker", "compose", "ps", "-q", service], cwd=ROOT, capture_output=True, text=True)
        container = done.stdout.strip()
        if container:
            found[service] = subprocess.run(["docker", "inspect", "--format", "{{.Image}}", container],
                                            capture_output=True, text=True).stdout.strip()
    return found


def snapshot():
    manifest = json.loads((ROOT / PROFILE).read_bytes())
    return {
        "own_files": {name: sha(HERE / name) for name in OWN if (HERE / name).is_file()},
        "profile_manifest": {PROFILE: sha(ROOT / PROFILE)},
        "profile_files": {path: sha(ROOT / path) for path in sorted(manifest["files"])},
        "pack_extra": {f"{PACK}/{name}": sha(ROOT / PACK / name) for name in PACK_EXTRA},
        "source": source_tree(),
        "images": images(),
    }


def main(mode):
    if mode == "write":
        if (HERE / "FREEZE.json").exists():
            raise SystemExit("FREEZE.json exists: the freeze is written once")
        data = {"frozen_at": datetime.now(UTC).isoformat(timespec="seconds"), **snapshot()}
        (HERE / "FREEZE.json").write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
        print(json.dumps({k: data[k] for k in ("frozen_at", "source", "images")}, indent=1))
        return 0
    frozen = json.loads((HERE / "FREEZE.json").read_bytes())
    now = snapshot()
    changed = []
    for group in ("own_files", "profile_manifest", "profile_files", "pack_extra"):
        for name, digest in frozen[group].items():
            if now[group].get(name) != digest:
                changed.append(f"{group}: {name}")
    if now["source"]["tree_of_working_files"] != frozen["source"]["tree_of_working_files"]:
        changed.append("source tree")
    for service, image in frozen["images"].items():
        if now["images"].get(service) != image:
            changed.append(f"image of {service}")
    print("unchanged" if not changed else "\n".join(changed))
    return 1 if changed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
