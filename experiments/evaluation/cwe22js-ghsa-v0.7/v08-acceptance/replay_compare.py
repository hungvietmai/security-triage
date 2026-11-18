"""Compare the replayed CWE-22 JavaScript units of the stored held-out scans (see replay_v08_in_api.py).

    python -X utf8 -I artifacts/cwe22js-eval/replay_compare.py

A check on outputs stored when the held-out split was measured with multi-cwe-v0.7, not a new
measurement: no snapshot is scanned again. For each of the 50 scans:
  control  the units rebuilt as multi-cwe-v0.7 makes them have exactly the stored unit keys, and
           the decisions the API shows for the stored units;
  v0.8     the units rebuilt as multi-cwe-v0.8 would make them hold the same alerts at the same
           places with the same decisions; only the family-named identity and pass name differ.
Writes replay-held_out-compare.json.
"""

import json
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
API = "http://127.0.0.1:8000/api/v1"


def units_of(scan_id, family):
    items, offset = [], 0
    while True:
        url = f"{API}/scans/{scan_id}/units?limit=100&offset={offset}&family={family}"
        page = json.loads(urllib.request.urlopen(url, timeout=300).read())
        items += page["items"]
        offset += 100
        if offset >= page["total"]:
            return items


def view(unit):
    return (unit["path"], json.dumps(unit["region"], sort_keys=True),
            tuple(r.split(":", 1)[1] for r in unit["raw_finding_ids"]),
            unit["priority"], unit["decision_id"], unit["disposition"], tuple(unit["kept_because"]),
            unit["reason"])


def main():
    replayed = json.loads((HERE / "replay-held_out.json").read_bytes())
    names = {}
    for folder in (HERE / "ghsa" / "runs-held_out").glob("*/*"):
        names[(folder / "scan-id.txt").read_text(encoding="utf-8").split()[0]] = f"{folder.parent.name}/{folder.name}"
    rows = []
    for scan_id, row in sorted(replayed.items(), key=lambda kv: names[kv[0]]):
        v07, v08 = row.get("v07", []), row.get("v08", [])
        shown = units_of(scan_id, "path-traversal-js")
        api_view = sorted((u["path"], u["start_line"], u["priority"], u["decision_id"], u["disposition"],
                           tuple(u["kept_because"]), u["reason"]) for u in shown)
        replay_view = sorted((u["path"], u["region"]["startLine"], u["priority"], u["decision_id"], u["disposition"],
                              tuple(u["kept_because"]), u["reason"]) for u in v07)
        rows.append({
            "snapshot": names[scan_id], "pass": row["pass"], "alerts": row.get("alerts", 0), "units": len(v07),
            "control_unit_keys_equal": sorted(u["unit_id"] for u in v07) == row["stored_unit_keys"],
            "control_decisions_equal_api": api_view == replay_view,
            "v08_equal_v07_but_family": sorted(map(view, v08)) == sorted(map(view, v07)),
            "v08_identities_differ": not ({u["unit_id"] for u in v08} & {u["unit_id"] for u in v07}) or not v07,
            "v08_filtered": sum(u["disposition"] != "review" for u in v08),
        })
    result = {
        "scans": len(rows), "alerts": sum(r["alerts"] for r in rows), "units": sum(r["units"] for r in rows),
        "passes": sorted({str(r["pass"]) for r in rows}),
        "all_control_unit_keys_equal": all(r["control_unit_keys_equal"] for r in rows),
        "all_control_decisions_equal_api": all(r["control_decisions_equal_api"] for r in rows),
        "all_v08_equal_v07_but_family": all(r["v08_equal_v07_but_family"] for r in rows),
        "v08_filtered": sum(r["v08_filtered"] for r in rows),
        "rows": rows,
    }
    (HERE / "replay-held_out-compare.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print({k: v for k, v in result.items() if k != "rows"})


if __name__ == "__main__":
    main()
