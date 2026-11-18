"""Join the standalone development run of the two CWE-22 queries with the development site labels.

    python -I artifacts/cwe22js-eval/dev/dev_score.py

Development data only. Reads dev/dev-run-*.json (dev_run.py) and ghsa/labels/sites-dev-*.json.
A unit is one reported place (file and start line), as the detection member makes it. A known site
(case labeled path_traversal or zip_slip) is reported when a unit of the same file starts inside
[pre_line, pre_end_line] of the pre-patch snapshot; a patched site is still reported when a unit of
the fix commit starts inside [post_line, post_end_line]. Writes dev/dev-score.json.
"""

import json
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
GHSA = HERE.parent / "ghsa"


def main():
    snapshots = {}
    for path in sorted(HERE.glob("dev-run-*.json")):
        snapshots.update(json.loads(path.read_text(encoding="utf-8"))["snapshots"])
    sites = {r["case"]: r for p in sorted((GHSA / "labels").glob("sites-dev-*.json"))
             for r in json.loads(p.read_text(encoding="utf-8"))}
    states = Counter(r["status"] if r["status"] != "done" else (r.get("analysis") or r.get("codeql_create"))
                     for r in snapshots.values())
    units = {}
    for key, record in snapshots.items():
        by_place = defaultdict(list)
        for alert in record.get("alerts", []):
            by_place[(alert["path"], alert["region"][0])].append(alert)
        units[key] = by_place
    alerts = sum(len(r.get("alerts", [])) for r in snapshots.values())
    unit_count = sum(len(u) for u in units.values())
    known = []
    for case, record in sorted(sites.items()):
        if record["case_label"] != "labeled" or record["weakness_kind"] not in ("path_traversal", "zip_slip"):
            continue
        for site in record["sites"]:
            pre = units.get(f"{case}|pre", {})
            post = units.get(f"{case}|post", {})
            hit = [p for p in pre if p[0] == site["file"] and site["pre_line"] <= p[1] <= site["pre_end_line"]]
            still = []
            if site.get("post_line"):
                end = site.get("post_end_line") or site["post_line"]
                still = [p for p in post if p[0] == site["file"] and site["post_line"] <= p[1] <= end]
            known.append({"case": case, "file": site["file"], "pre": [site["pre_line"], site["pre_end_line"]],
                          "reported": bool(hit), "rules": sorted({a["rule"] for p in hit for a in pre[p]}),
                          "post": site.get("post"), "still_reported_after_fix": bool(still),
                          "snapshot_state": snapshots.get(f"{case}|pre", {}).get("status")})
    cases_hit = {k["case"] for k in known if k["reported"]}
    cases_labeled = {k["case"] for k in known}
    result = {
        "snapshots": len(snapshots), "states": dict(states), "alerts": alerts, "units": unit_count,
        "alerts_by_rule": dict(Counter(a["rule"] for r in snapshots.values() for a in r.get("alerts", []))),
        "units_by_role": dict(Counter(k.split("|")[1] for k, u in units.items() for _ in u)),
        "snapshots_with_alerts": sum(1 for u in units.values() if u),
        "known_sites": len(known), "known_sites_reported": sum(k["reported"] for k in known),
        "cases_with_known_sites": len(cases_labeled), "cases_hit": len(cases_hit),
        "patched_sites_still_reported": sum(k["still_reported_after_fix"] for k in known),
        "known": known,
        "units_per_snapshot": {k: [[p[0], p[1], sorted({a["rule"] for a in v})] for p, v in sorted(u.items())]
                               for k, u in sorted(units.items()) if u},
    }
    (HERE / "dev-score.json").write_bytes((json.dumps(result, indent=1, ensure_ascii=False) + "\n").encode())
    print(json.dumps({k: v for k, v in result.items() if k not in ("known", "units_per_snapshot")},
                     ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
