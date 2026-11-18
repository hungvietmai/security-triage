"""Fetch the npm archives of the 84 development sources that the label cache does not hold.

    python experiments/evaluation/js-evidence-v0.4/fetch_archives.py <out-dir>

An archive is kept only when its SHA-256 equals the snapshot the saved v0.3 export scanned, so
the development run reads exactly the bytes v0.3 read. Archives are never unpacked here.
"""

import hashlib
import json
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
MATCHING = HERE.parent / "js-matching-v0.3"
CACHE = HERE.parents[2] / "artifacts" / "js-labels-v0.3" / "cache"


def main(out):
    out.mkdir(parents=True, exist_ok=True)
    sources = json.loads((MATCHING / "sources.json").read_bytes())["sources"]
    result = {}
    for source in sources:
        name = source["package"].replace("/", "__")
        target = out / f"{name}@{source['version']}.tgz"
        expected = json.loads((MATCHING / "inputs" / source["id"] / "report.json").read_bytes())[
            "snapshot"
        ]["sha256"]
        if (CACHE / target.name).is_file() or target.is_file():
            result[source["id"]] = "present"
            continue
        base = source["package"].rsplit("/", 1)[-1]
        url = f"https://registry.npmjs.org/{source['package']}/-/{base}-{source['version']}.tgz"
        request = urllib.request.Request(url, headers={"User-Agent": "security-triage-dev-run"})
        with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 (fixed host)
            data = response.read()
        if hashlib.sha256(data).hexdigest() != expected:
            result[source["id"]] = "sha256_differs"
            continue
        target.write_bytes(data)
        result[source["id"]] = "fetched"
    print(json.dumps({k: sum(1 for v in result.values() if v == k) for k in set(result.values())}))
    for key, value in result.items():
        if value == "sha256_differs":
            print("differs:", key)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
