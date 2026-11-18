"""Scan the unlabeled development sources with one profile and save every result read back.

    python artifacts/cwe22js-eval/scan_dev.py PROFILE OUTDIR NAME[=SCAN_ID] ...

NAME is one of the eight development sources of the CWE-918 checks: five-families (new,
dev-input/five-families, stored once by seed_dir.py), four-families (section 24), three-families,
pygoat, vulpy, dsvpwa, dvpwa, nodegoat (P2b). Each is scanned on the snapshot it was stored as, so
every profile sees the same bytes. NAME=SCAN_ID collects a scan already queued instead of queuing
one. For each NAME, OUTDIR/NAME.json holds the scan, every unit with its detail, the report and
the SARIF, all read through the API. Unlabeled sources only; nothing is executed. Run from the
repository root.
"""

import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
API = "http://127.0.0.1:8000/api/v1"
P2B = ROOT / "artifacts" / "multi-cwe-p2b" / "dev"
SEEDS = {
    "six-families": HERE / "dev-input" / "six-families-seed.json",
    "five-families": ROOT / "artifacts" / "cwe918-eval" / "dev-input" / "five-families-seed.json",
    "four-families": ROOT / "artifacts" / "cwe79-eval" / "dev-input" / "four-families-seed.json",
}


def call(path):
    return json.loads(urllib.request.urlopen(API + path, timeout=300).read())


def snapshot_of(name):
    """The stored snapshot ID of a development source."""
    if name in SEEDS:
        seed = json.loads(SEEDS[name].read_text(encoding="utf-8"))
        return call(f"/scans/{next(iter(seed['scans'].values()))}")["snapshot"]["id"]
    return json.loads((P2B / f"{name}.json").read_text(encoding="utf-8"))["scan"]["snapshot"]["id"]


def collect(scan_id):
    for _ in range(4000):
        scan = call(f"/scans/{scan_id}")
        if scan["status"] not in {"queued", "running"}:
            break
        time.sleep(5)
    units, offset = [], 0
    while True:
        page = call(f"/scans/{scan_id}/units?limit=100&offset={offset}")
        units += page["items"]
        offset += 100
        if offset >= page["total"]:
            break
    return {
        "scan": scan,
        "units": [call(f"/scans/{scan_id}/units/{unit['id']}") for unit in units],
        "report": call(f"/scans/{scan_id}/report"),
        "sarif": call(f"/scans/{scan_id}/report.sarif"),
    }


if __name__ == "__main__":
    profile, outdir = sys.argv[1], ROOT / sys.argv[2]
    outdir.mkdir(parents=True, exist_ok=True)
    queued = {}
    for arg in sys.argv[3:]:
        name, _, existing = arg.partition("=")
        if existing:
            queued[name] = existing
            continue
        with (ROOT / "artifacts" / "cwe89-eval" / "queue_scan.py").open("rb") as script:
            out = subprocess.run(
                ["docker", "compose", "exec", "-T", "api", "python", "-", snapshot_of(name), profile],
                stdin=script, capture_output=True, check=True,
            ).stdout
        queued[name] = json.loads(out.decode().strip().splitlines()[-1])["scan"]
        print("queued", name, queued[name], flush=True)
    for name, scan_id in queued.items():
        data = collect(scan_id)
        assert data["scan"]["profile"] == profile, (name, data["scan"]["profile"])
        (outdir / f"{name}.json").write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
        print(name, scan_id, data["scan"]["status"], "units", len(data["units"]), flush=True)
