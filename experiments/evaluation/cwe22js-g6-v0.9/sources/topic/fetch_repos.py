"""Fetch the GitHub repositories with the topic `multer` (Search API, metadata only).

    python -I artifacts/cwe22js-eval/topic/fetch_repos.py

GET https://api.github.com/search/repositories?q=topic:multer&sort=stars&order=desc&per_page=100&page=N for
N = 1..10 (the API returns at most 1 000 results), into repos/page-<N>.json, and the UTC time into
repos/fetched-at.txt. Unauthenticated, through curl, 7 seconds between requests (the Search API allows 10 a
minute). Stops at the first page with fewer than 100 items. No repository content is read.
"""

import json
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
URL = "https://api.github.com/search/repositories?q=topic:multer&sort=stars&order=desc&per_page=100&page={}"


def main():
    folder = HERE / "repos"
    folder.mkdir(exist_ok=True)
    (folder / "fetched-at.txt").write_text(datetime.now(UTC).isoformat(timespec="seconds") + "\n")
    seen = set()
    for page in range(1, 11):
        with tempfile.TemporaryDirectory() as tmp:
            body = Path(tmp) / "body.json"
            subprocess.run(["curl", "-sS", "-f", "--max-time", "120", "-A", "security-triage-evaluation",
                            "-H", "Accept: application/vnd.github+json", "-o", str(body), URL.format(page)], check=True)
            data = json.loads(body.read_text(encoding="utf-8"))
        items = data.get("items", [])
        names = [item["full_name"] for item in items]
        if seen & set(names):
            raise SystemExit(f"repositories repeat on page {page}")
        seen.update(names)
        (folder / f"page-{page}.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
        print(page, len(items), data.get("total_count"), data.get("incomplete_results"), flush=True)
        if len(items) < 100:
            break
        time.sleep(7)
    print("repositories", len(seen))


if __name__ == "__main__":
    main()
