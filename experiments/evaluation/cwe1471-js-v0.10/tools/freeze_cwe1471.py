"""Lock (or check) the CWE-1471 pilot before the held-out case is opened.

    python -X utf8 -I artifacts/cwe1471-eval/tools/freeze_cwe1471.py lock|check

Hashes the protocol, the definitions of Q and P, the held-out selection, the scripts, the query pack, the
cross-check code, the profiles and the composition code they rely on, and records the worker image.
"""

import datetime
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path("D:/security-triage")
HERE = ROOT / "artifacts/cwe1471-eval"
LOCK = HERE / "LOCK-CWE1471.json"
LOCAL = [
    "PROTOCOL-CWE1471.md", "FREEZE-PROTOCOL.json", "DESIGN-QP.md", "heldout/SELECTION.md",
    "tools/run_baseline.sh", "tools/run_pack.sh", "tools/run_v09.py", "tools/crosscheck_sarif.py",
    "tools/score_cwe1471.py", "tools/rules-js.json",
    "heldout/archives/fastify-b06a196b694c0c7aed53976cd77456f1ad7d4c9f.tar.gz",
    "heldout/archives/fastify-3ce3ae6752dbed672759856081af9cb1e2733105.tar.gz",
]
REPOSITORY = [
    "backend/app/triage/parser_differential.py",
    "backend/app/scanners/profile.py",
    "backend/app/workflows/scans/detection.py",
    "backend/app/workflows/scans/families.py",
    "backend/app/workflows/scans/task.py",
    "backend/Dockerfile.worker",
    "profiles/parser-differential-js-v0.1/profile.json",
    "profiles/parser-differential-js-v0.1/javascript.json",
    "profiles/parser-differential-js-v0.1/CROSSCHECK.md",
    "profiles/multi-cwe-v0.10/profile.json",
    "profiles/multi-cwe-v0.10/COMPOSITION.md",
] + sorted(
    p.relative_to(ROOT).as_posix()
    for p in (ROOT / "rules/codeql/parser-differential-js-v0.1").rglob("*")
    if p.is_file() and "__pycache__" not in p.parts
)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def current() -> dict:
    files = {name: digest(HERE / name) for name in LOCAL}
    files.update({name: digest(ROOT / name) for name in REPOSITORY})
    return files


def image() -> str:
    done = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", "security-triage-worker:v010-dev"],
                          capture_output=True, text=True, check=True)
    return done.stdout.strip()


def main(mode: str) -> None:
    if mode == "lock":
        if LOCK.exists():
            raise SystemExit("already locked")
        record = {"locked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                  "worker_image": image(), "files": current()}
        LOCK.write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
        print("locked", record["locked_at"], len(record["files"]), "files", record["worker_image"][:19])
        return
    record = json.loads(LOCK.read_text(encoding="utf-8"))
    now = current()
    changed = sorted(k for k in record["files"] if now.get(k) != record["files"][k])
    print("unchanged" if not changed and image() == record["worker_image"] else f"CHANGED: {changed}")


if __name__ == "__main__":
    main(sys.argv[1])
