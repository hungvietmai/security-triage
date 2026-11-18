"""Score one split of the CWE-22 JavaScript study: CodeQL alone, after merging, after adjudication.

    python -I artifacts/cwe22js-eval/ghsa/score.py SPLIT --sites FILE --units FILE [--json OUT]

Reads cases-SPLIT.json, runs-SPLIT/<case>/<pre|post>/ (one scan per snapshot through the application),
the merged site labels (--sites: {"cases": [...]}, LABELING.md part 1) and the merged unit labels
(--units: {"labels": [...]}, part 2). Writes nothing but OUT.

Scan state: the manifest's `scan_status`, `other_bytes` when the scanned archive is not the pinned one,
and the state of the family's JavaScript pass (`family_run`: the report's step codeql-path-traversal-js).
The primary table holds the pre-patch snapshots scanned on the pinned bytes, whose scan did not fail and
whose path-traversal-js pass completed, whatever another family's state: the families of a composite
scan are independent, so another family's partial run leaves this family's units as they are. The scan
states are reported apart; other snapshots are listed and never pooled.

Configurations, on the same snapshots:
  codeql_alone        every raw alert of the pass codeql-path-traversal-js is one review item
  after_merge         every unit of the family path-traversal-js (one reported place) is one item
  after_adjudication  the units not filtered (the family has no filter condition: equal to after_merge)

Labels: an item takes the labels of the unit at its place (case|role|path|start line). A unit at a
known pre-patch site (case labeled path_traversal or zip_slip; start line inside [pre_line,
pre_end_line] of that file) is also Có lỗi. Two different labels make it "disputed", counted with
Chưa xác định. Precision is Có lỗi / (Có lỗi + An toàn) over items; recall is known sites with at least
one item starting inside their span, over known sites; a case is hit when one of its sites is.
"""

import argparse
import json
import statistics
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
FAMILY = "path-traversal-js"
PASS = "codeql-path-traversal-js"
STEPS = ("codeql-create", "codeql", PASS)


def ratio(a, b):
    return round(a / b, 4) if b else None


def scan_seconds(report):
    try:
        start = datetime.fromisoformat(report["started_at"].replace("Z", "+00:00"))
        end = datetime.fromisoformat(report["finished_at"].replace("Z", "+00:00"))
    except (KeyError, TypeError, AttributeError, ValueError):
        return None
    return (end - start).total_seconds()


def snapshot(split, case, role):
    folder = HERE / f"runs-{split}" / case / role
    if not (folder / "manifest.json").is_file():
        return {"state": "not_scanned"}
    manifest = json.loads((folder / "manifest.json").read_bytes())
    report = json.loads((folder / "report.json").read_bytes())
    sarif = json.loads((folder / "report.sarif").read_bytes())
    state = manifest["scan_status"] if manifest["pinned_bytes"] else "other_bytes"
    alerts = [(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
               r["locations"][0]["physicalLocation"]["region"]["startLine"])
              for run in sarif.get("runs", []) if run["tool"]["driver"]["name"] == PASS for r in run["results"]]
    units = [c for c in report.get("candidates", []) if c.get("analysis_family") == FAMILY]
    steps = report.get("steps", {}).get("javascript", {})
    # The state of the family's own pass in the JavaScript run (a report lists no family without units).
    return {"state": state, "family_run": (steps.get(PASS) or {}).get("status", "absent"), "alerts": alerts,
            "units": [(c["path"], c["start_line"], c["disposition"]) for c in units],
            "seconds": {name: steps[name].get("seconds") for name in STEPS if name in steps},
            "scan_seconds": scan_seconds(report)}


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("split")
    parser.add_argument("--sites", type=Path, required=True)
    parser.add_argument("--units", type=Path, required=True)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    cases = json.loads((HERE / f"cases-{args.split}.json").read_bytes())["cases"]
    sites = {s["case"]: s for s in json.loads(args.sites.read_bytes())["cases"]}
    labels = defaultdict(set)
    for row in json.loads(args.units.read_bytes())["labels"]:
        labels[row["key"]].add(row["label"])

    snaps = {(c["case"], role): snapshot(args.split, c["case"], role) for c in cases for role in ("pre", "post")}
    states = Counter(f"{role}:{s['state']}:{s.get('family_run')}" for (_, role), s in snaps.items())
    def usable(snap):
        return snap["state"] in ("completed", "partial") and snap["family_run"] == "completed"

    primary = [c["case"] for c in cases if usable(snaps[(c["case"], "pre")])]

    def known(case):
        record = sites.get(case) or {}
        if record.get("case_label") != "labeled" or record.get("weakness_kind") not in ("path_traversal", "zip_slip"):
            return []
        return [(s["file"], int(s["pre_line"]), int(s["pre_end_line"])) for s in record["sites"]]

    def label_of(case, role, path, line):
        values = set(labels.get(f"{case}|{role}|{path}|{line}", set()))
        if role == "pre" and any(f == path and a <= line <= b for f, a, b in known(case)):
            values.add("Có lỗi")
        return None if not values else ("disputed" if len(values) > 1 else next(iter(values)))

    def table(chosen, role):
        rows = {}
        for name in ("codeql_alone", "after_merge", "after_adjudication"):
            items, detected, sites_total, hit_cases, cases_with_sites = [], 0, 0, 0, 0
            for case in chosen:
                snap = snaps[(case, role)]
                if name == "codeql_alone":
                    places = list(snap["alerts"])
                elif name == "after_merge":
                    places = [(p, l) for p, l, _ in snap["units"]]
                else:
                    places = [(p, l) for p, l, d in snap["units"] if d != "filtered"]
                items += [(case, p, l) for p, l in places]
                if role == "pre":
                    spans = known(case)
                    found = [any(p == f and a <= l <= b for p, l in places) for f, a, b in spans]
                    sites_total += len(spans)
                    detected += sum(found)
                    if spans:
                        cases_with_sites += 1
                        hit_cases += any(found)
            values = Counter(label_of(case, role, p, l) for case, p, l in items)
            tp, fp = values["Có lỗi"], values["An toàn"]
            precision, recall = ratio(tp, tp + fp), ratio(detected, sites_total) if role == "pre" else None
            rows[name] = {
                "review_items": len(items), "known_sites": sites_total, "known_sites_detected": detected,
                "known_sites_missed": sites_total - detected, "cases_with_known_sites": cases_with_sites,
                "cases_hit": hit_cases, "cases_missed": cases_with_sites - hit_cases,
                "labeled_vulnerable": tp, "labeled_safe": fp,
                "labeled_undetermined_or_disputed": values["Chưa xác định"] + values["disputed"],
                "unlabeled": values[None], "precision_labeled": precision, "recall_known_sites": recall,
                "f1": round(2 * precision * recall / (precision + recall), 4) if precision and recall else None,
            }
        merged = {(case, p, l) for case in chosen for p, l, _ in snaps[(case, role)]["units"]}
        filtered = [(case, p, l) for case in chosen for p, l, d in snaps[(case, role)]["units"] if d == "filtered"]
        by_label = Counter(label_of(case, role, p, l) for case, p, l in filtered)
        return {"snapshots": len(chosen), "configurations": rows,
                "units_holding_several_alerts": sum(1 for case in chosen for unit in set(snaps[(case, role)]["alerts"])
                                                    if snaps[(case, role)]["alerts"].count(unit) > 1),
                "merged_units": len(merged),
                "filtered": {"units": len(filtered), "safe": by_label["An toàn"],
                             "wrongly_filtered_vulnerable_or_undetermined": by_label["Có lỗi"] + by_label["Chưa xác định"] + by_label["disputed"],
                             "unlabeled": by_label[None]}}

    post_completed = [c["case"] for c in cases if usable(snaps[(c["case"], "post")])]
    seconds = defaultdict(list)
    for snap in snaps.values():
        if snap["state"] in ("completed", "partial") and snap["family_run"] == "completed":
            for name, value in snap["seconds"].items():
                if value is not None:
                    seconds[name].append(value)
            if snap["scan_seconds"] is not None:
                seconds["scan (worker)"].append(snap["scan_seconds"])
    result = {
        "split": args.split, "cases": len(cases), "scans": dict(sorted(states.items())),
        "primary_pre_completed": table(primary, "pre"),
        "post_completed": table(post_completed, "post"),
        "not_in_primary_table": sorted(c["case"] for c in cases if c["case"] not in primary),
        "step_seconds": {name: {"runs": len(v), "median": round(statistics.median(v), 2), "max": round(max(v), 2)}
                         for name, v in sorted(seconds.items())},
    }
    rule = result["primary_pre_completed"]["filtered"]
    result["integration_rule"] = {
        "false_positives_filtered": rule["safe"], "wrongly_filtered": rule["wrongly_filtered_vulnerable_or_undetermined"],
        "enable_filtering": rule["safe"] > 0 and rule["wrongly_filtered_vulnerable_or_undetermined"] == 0,
    }
    text = json.dumps(result, indent=1, ensure_ascii=False) + "\n"
    if args.json:
        args.json.write_bytes(text.encode("utf-8"))
    print(text, end="")


if __name__ == "__main__":
    main()
