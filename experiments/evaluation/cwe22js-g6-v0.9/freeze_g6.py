"""Lock of the G6 measurement: the protocol, its scripts, the profile manifests, the pack and the rule's code.

    python -I artifacts/cwe22js-eval/rule/freeze_g6.py write    # once, before the reserve is built or read
    python -I artifacts/cwe22js-eval/rule/freeze_g6.py check    # later: nothing changed

Writes rule/LOCK-G6.json: the UTC time, the ID of the worker image tagged v09-measure, and the SHA-256 of
every file named below (paths relative to this folder or to the repository root).
"""

import hashlib
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RECORD = HERE / "LOCK-G6.json"
LOCAL = ["PROTOCOL-G6.md", "freeze_g6.py", "build_reserve.py", "measure_g6.py", "make_packets_g6.py",
         "score_g6.py", "checks.py", "../topic/build_cases_t1.py", "../topic/DEVIATIONS.md",
         "../topic/build_cases.py", "../ghsa/build_cases.py", "../ghsa/candidates.json", "../topic/candidates.json"]
REPOSITORY = [
    "profiles/multi-cwe-v0.9/profile.json", "profiles/multi-cwe-v0.9/COMPOSITION.md",
    "profiles/path-traversal-js-v0.3/profile.json", "profiles/path-traversal-js-v0.3/javascript.json",
    "profiles/path-traversal-js-v0.3/FILTER.md",
    "rules/codeql/path-traversal-evidence-js-v0.1/PathConstruction.qll",
    "rules/codeql/path-traversal-evidence-js-v0.1/qlpack.yml",
    "rules/codeql/path-traversal-evidence-js-v0.1/codeql-pack.lock.yml",
    "rules/codeql/path-traversal-evidence-js-v0.1/README.md",
    "rules/codeql/path-traversal-evidence-js-v0.1/queries/path_injection_sinks.ql",
    "rules/codeql/path-traversal-evidence-js-v0.1/queries/server_chosen_path.ql",
    "backend/app/triage/path_evidence.py", "backend/app/workflows/scans/families.py",
    "backend/app/workflows/scans/detection.py", "backend/app/scanners/profile.py",
    "backend/app/workflows/scans/task.py", "backend/Dockerfile.worker",
]


def digests():
    out = {f"rule/{name}" if not name.startswith("..") else name[3:]: hashlib.sha256((HERE / name).read_bytes()).hexdigest()
           for name in LOCAL}
    out.update({name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in REPOSITORY})
    return out


def image():
    done = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", "security-triage-worker:v09-measure"],
                          capture_output=True, text=True, encoding="utf-8")
    return done.stdout.strip() or None


def main(mode):
    if mode == "write":
        if RECORD.exists() or (HERE / "reserve").exists():
            raise SystemExit("already locked or the reserve was already built")
        record = {"locked_at": datetime.now(UTC).isoformat(timespec="seconds"), "worker_image": image(),
                  "files": digests()}
        RECORD.write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
        print(record["locked_at"], record["worker_image"])
    else:
        record = json.loads(RECORD.read_text(encoding="utf-8"))
        changed = sorted(n for n, d in digests().items() if record["files"].get(n) != d)
        print("changed: " + ", ".join(changed) if changed else "unchanged")
        raise SystemExit(1 if changed else 0)


if __name__ == "__main__":
    main(sys.argv[1])
