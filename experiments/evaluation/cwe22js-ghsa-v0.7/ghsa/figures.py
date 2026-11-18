"""Figures of the CWE-22 JavaScript held-out measurement that score.py does not compute.

    python -X utf8 -I figures.py [--json OUT]

Written after scoring, not frozen. Reads only files of this folder: cases-held_out.json, sites-held_out.json,
unit-labels-held_out.json, unit-agreement-held_out.json, score-held_out.json and runs-held_out/. Uses the
rules of score.py (a usable snapshot: scan completed or partial on the pinned bytes and the family's pass
completed; a site is hit when a unit or alert of the same file starts inside its pre-patch line span).
"""

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
FAMILY = "path-traversal-js"
PASS = "codeql-path-traversal-js"


def load(name):
    return json.loads((HERE / name).read_bytes())


def snapshot(case, role):
    folder = HERE / "runs-held_out" / case / role
    manifest = json.loads((folder / "manifest.json").read_bytes())
    report = json.loads((folder / "report.json").read_bytes())
    steps = report.get("steps", {}).get("javascript", {})
    units = [(c["path"], c["start_line"], c["disposition"], c["evidence_state"])
             for c in report.get("candidates", []) if c.get("analysis_family") == FAMILY]
    return {"scan": manifest["scan_status"] if manifest["pinned_bytes"] else "other_bytes",
            "pass": (steps.get(PASS) or {}).get("status", "absent"),
            "pass_alerts": (steps.get(PASS) or {}).get("raw_findings"), "units": units,
            "error": manifest.get("error_message")}


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    cases = [c["case"] for c in load("cases-held_out.json")["cases"]]
    sites = {s["case"]: s for s in load("sites-held_out.json")["cases"]}
    labels = defaultdict(list)
    for row in load("unit-labels-held_out.json")["labels"]:
        labels[row["key"]].append(row)

    def known(case):
        record = sites.get(case) or {}
        if record.get("case_label") != "labeled" or record.get("weakness_kind") not in ("path_traversal", "zip_slip"):
            return []
        return [(s["file"], int(s["pre_line"]), int(s["pre_end_line"])) for s in record["sites"]]

    def unit_label(case, role, path, line):
        rows = labels.get(f"{case}|{role}|{path}|{line}", [])
        values = {r["label"] for r in rows}
        if role == "pre" and any(f == path and a <= line <= b for f, a, b in known(case)):
            values.add("Có lỗi")
        label = None if not values else ("disputed" if len(values) > 1 else next(iter(values)))
        classes = sorted({r.get("class") for r in rows if r.get("label") == "An toàn" and r.get("class")})
        return label, classes

    per_case, excluded = [], []
    safe_reasons = {"primary_pre": Counter(), "post_usable": Counter(), "excluded_cases": Counter()}
    for case in cases:
        record = sites.get(case) or {}
        usable_pre = snapshot(case, "pre")
        bucket_pre = ("primary_pre" if usable_pre["scan"] in ("completed", "partial") and usable_pre["pass"] == "completed"
                      else "excluded_cases")
        row = {"case": case, "weakness_kind": record.get("weakness_kind"), "case_label": record.get("case_label"),
               "known_sites": len(known(case))}
        for role in ("pre", "post"):
            snap = snapshot(case, role)
            places = sorted({(p, l) for p, l, _, _ in snap["units"]})
            found = [any(p == f and a <= l <= b for p, l in places) for f, a, b in known(case)] if role == "pre" else []
            values = Counter()
            for p, l in places:
                label, classes = unit_label(case, role, p, l)
                values[label] += 1
                usable = snap["scan"] in ("completed", "partial") and snap["pass"] == "completed"
                bucket = bucket_pre if role == "pre" else ("post_usable" if usable else "excluded_cases")
                if label == "An toàn":
                    for name in classes or ["(no class)"]:
                        safe_reasons[bucket][name] += 1
            row[role] = {"scan": snap["scan"], "pass": snap["pass"], "units": len(snap["units"]), "places": len(places),
                         "labels": dict(sorted((str(k), v) for k, v in values.items())),
                         "known_sites_hit": sum(found) if role == "pre" else None, "error": snap["error"]}
        usable = row["pre"]["scan"] in ("completed", "partial") and row["pre"]["pass"] == "completed"
        row["in_primary_table"] = usable
        per_case.append(row)
        if not usable:
            excluded.append(row)

    primary = [r for r in per_case if r["in_primary_table"]]
    with_sites = [r for r in primary if r["known_sites"]]
    result = {
        "cases": len(cases),
        "by_weakness_kind": dict(Counter(f"{r['weakness_kind']}:{r['case_label']}" for r in per_case)),
        "primary": {
            "cases": len(primary), "cases_with_known_sites": len(with_sites),
            "cases_hit": sum(1 for r in with_sites if r["pre"]["known_sites_hit"]),
            "cases_with_units": sum(1 for r in primary if r["pre"]["units"]),
            "cases_with_known_sites_and_no_unit": sum(1 for r in with_sites if not r["pre"]["units"]),
        },
        "safe_reasons": {role: dict(c.most_common()) for role, c in safe_reasons.items()},
        "excluded": excluded,
        "agreement": load("unit-agreement-held_out.json"),
        "per_case": per_case,
    }
    text = json.dumps(result, indent=1, ensure_ascii=False) + "\n"
    if args.json:
        args.json.write_bytes(text.encode("utf-8"))
    print(text, end="")


if __name__ == "__main__":
    main()
