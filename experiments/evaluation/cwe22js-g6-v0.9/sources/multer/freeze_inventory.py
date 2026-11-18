"""Freeze of the multer source: the inventory rule and the split, before any fetch.

    python -I artifacts/cwe22js-eval/multer/freeze_inventory.py write   # once, before fetch_advisories.py
    python -I artifacts/cwe22js-eval/multer/freeze_inventory.py check   # later: nothing changed

Writes FREEZE-MULTER-INVENTORY.json: the UTC time and the SHA-256 of the protocol, the four scripts, the
two scripts of ../ghsa/ they reuse and the upload and extra candidates they exclude.
"""

import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
FILES = ["PROTOCOL-MULTER-INVENTORY.md", "fetch_advisories.py", "inventory.py", "build_cases.py",
         "freeze_inventory.py", "../ghsa/inventory.py", "../ghsa/build_cases.py",
         "../upload/candidates.json", "../extra/candidates.json"]
RECORD = HERE / "FREEZE-MULTER-INVENTORY.json"


def digests():
    return {name: hashlib.sha256((HERE / name).read_bytes()).hexdigest() for name in FILES}


def main(mode):
    if mode == "write":
        if RECORD.exists() or (HERE / "advisories").exists():
            raise SystemExit("already frozen or advisories already fetched")
        record = {"frozen_at": datetime.now(UTC).isoformat(timespec="seconds"), "files": digests()}
        RECORD.write_bytes((json.dumps(record, indent=1) + "\n").encode())
        print(record["frozen_at"])
    else:
        record = json.loads(RECORD.read_bytes())
        changed = sorted(n for n, d in digests().items() if record["files"][n] != d)
        print("changed: " + ", ".join(changed) if changed else "unchanged")
        raise SystemExit(1 if changed else 0)


if __name__ == "__main__":
    main(sys.argv[1])
