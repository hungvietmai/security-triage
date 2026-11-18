"""Fetch the npm CWE-78 and CWE-77 advisories of the GitHub Advisory Database. Metadata only.

    python -I artifacts/cwe78-js-eval/ghsa/fetch_advisories.py

GET https://api.github.com/advisories?ecosystem=npm&cwes=78,77&type=reviewed&per_page=100, then
every page the `Link` header names as `rel="next"` (the endpoint pages by cursor), into
advisories/page-npm-<n>.json, and the UTC time into advisories/fetched-at.txt. Fails if a GHSA ID
appears twice. No repository and no source code is read. Requests go through curl: Python's
certificate store on the machine used cannot verify api.github.com.
"""

import json
import re
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIRST = "https://api.github.com/advisories?ecosystem=npm&cwes=78,77&type=reviewed&per_page=100"
NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')


def main():
    folder = HERE / "advisories"
    folder.mkdir(exist_ok=True)
    (folder / "fetched-at.txt").write_text(datetime.now(UTC).isoformat(timespec="seconds") + "\n")
    url, page, seen = FIRST, 1, set()
    while url:
        with tempfile.TemporaryDirectory() as tmp:
            body, head = Path(tmp) / "body.json", Path(tmp) / "headers.txt"
            subprocess.run(["curl", "-sS", "-f", "--max-time", "120", "-A", "security-triage-evaluation",
                            "-H", "Accept: application/vnd.github+json", "-D", str(head), "-o", str(body), url],
                           check=True)
            data = json.loads(body.read_text(encoding="utf-8"))
            link = next((line.split(":", 1)[1] for line in head.read_text(encoding="utf-8").splitlines()
                         if line.lower().startswith("link:")), "")
        ids = [advisory["ghsa_id"] for advisory in data]
        repeated = seen & set(ids)
        if repeated or len(set(ids)) != len(ids):
            raise SystemExit(f"GHSA IDs repeat on page {page}: {sorted(repeated)[:5]}")
        seen.update(ids)
        (folder / f"page-npm-{page}.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
        print(page, len(data), flush=True)
        match = NEXT.search(link)
        url = match.group(1) if match and data else None
        page += 1
        time.sleep(2)
    print("advisories", len(seen))


if __name__ == "__main__":
    main()
