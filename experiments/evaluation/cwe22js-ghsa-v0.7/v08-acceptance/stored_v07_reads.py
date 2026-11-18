"""Open every stored multi-cwe-v0.7 scan of the CWE-22 study through the current API and export it.

    python -X utf8 -I artifacts/cwe22js-eval/stored_v07_reads.py

For each scan of ghsa/runs-held_out and ghsa/runs-development (108 scans, read once when they were
measured): GET the scan, its report and its SARIF export from the running API, and compare them with
the report.json and report.sarif stored then. The SARIF export must be equal as JSON. The report may
differ only by keys this round added (each candidate's language and profile_id, each family's
per-language rows); every other value must be equal. Nothing is scanned. Writes stored-v07-reads.json.
"""

import json
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
API = "http://127.0.0.1:8000/api/v1"
ADDED = {"candidates": {"language", "profile_id"}, "families": {"languages"}}


def call(path):
    with urllib.request.urlopen(API + path, timeout=300) as response:
        return response.status, json.loads(response.read())


def without_added(report):
    report = json.loads(json.dumps(report))
    for key, names in ADDED.items():
        for row in report.get(key, []):
            for name in names:
                row.pop(name, None)
    return report


def main():
    rows, problems = [], []
    for split in ("held_out", "development"):
        for folder in sorted((HERE / "ghsa" / f"runs-{split}").glob("*/*")):
            if not (folder / "scan-id.txt").is_file():
                continue
            scan_id = (folder / "scan-id.txt").read_text(encoding="utf-8").split()[0]
            status, scan = call(f"/scans/{scan_id}")
            _, report = call(f"/scans/{scan_id}/report")
            _, sarif = call(f"/scans/{scan_id}/report.sarif")
            stored_report = json.loads((folder / "report.json").read_bytes())
            stored_sarif = json.loads((folder / "report.sarif").read_bytes())
            added_ok = all(
                set(c) - set(s) <= ADDED["candidates"]
                for c, s in zip(report["candidates"], stored_report["candidates"], strict=True)
            )
            row = {
                "split": split, "snapshot": f"{folder.parent.name}/{folder.name}", "scan_id": scan_id,
                "http": status, "profile": scan["profile"], "status": scan["status"],
                "families": [f["family"] for f in scan["families"]],
                "sarif_equal": sarif == stored_sarif,
                "report_equal_but_added_keys": without_added(report) == stored_report and added_ok,
                "candidates": len(report["candidates"]),
            }
            rows.append(row)
            if not (row["sarif_equal"] and row["report_equal_but_added_keys"] and status == 200):
                problems.append(row["snapshot"])
    result = {"scans": len(rows), "profiles": sorted({r["profile"] for r in rows}),
              "sarif_equal": sum(r["sarif_equal"] for r in rows),
              "report_equal_but_added_keys": sum(r["report_equal_but_added_keys"] for r in rows),
              "problems": problems, "rows": rows}
    (HERE / "stored-v07-reads.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print({k: v for k, v in result.items() if k != "rows"})


if __name__ == "__main__":
    main()
