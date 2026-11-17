"""Merge, check and freeze the CWE-918 labels (LABELING.md, PROTOCOL-GHSA-SSRF.md section 4). No tool runs.

    python -I artifacts/cwe918-eval/ghsa/merge_labels.py [--spans]

1. Reads labels/batch-0..4.json (first labelers; batch 4 is the main agent's label of the case added by
   the second build) and checks that every case of cases.json has exactly
   one record, with the fields and values of LABELING.md, and that every location's file exists on
   the pre-patch commit with 1 <= start <= end <= its line count. With --spans, prints the code of
   every labeled span for the second reader.
2. Agreement on the review sample (labels/review-sample.txt) between the first labeler and the
   independent second labeling (labels/review-main.json): case label, weakness kind, location (same
   file and overlapping spans), certainty and post-patch label of matched locations.
3. Final labels: the first labeler's record, except where labels/adjudication.json names a decision
   (a record taken from the second labeling, or a corrected record, with its reason). Writes
   labels.json and label-review.json.
"""

import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
LABELS = HERE / "labels"
KINDS = {"request_sink", "non_http_connection", "validator", "other"}


def git_lines(case, path):
    repo = HERE / "repos" / case["repository"].replace("/", "__")
    out = subprocess.run(["git", "-C", str(repo), "show", f"{case['pre_commit']}:{path}"], capture_output=True)
    return out.stdout.decode("utf-8", errors="replace").splitlines() if out.returncode == 0 else None


def check(record, case):
    problems = []
    if record.get("case_label") not in ("labeled", "chưa xác định"):
        problems.append("case_label")
    if record.get("weakness_kind") not in KINDS and record.get("case_label") == "labeled":
        problems.append("weakness_kind")
    if record.get("case_label") == "labeled" and not record.get("locations"):
        problems.append("labeled without locations")
    if record.get("case_label") == "chưa xác định" and record.get("locations"):
        problems.append("chưa xác định with locations")
    for loc in record.get("locations", []):
        if loc.get("pre") != "Có lỗi" or loc.get("certainty") not in ("cao", "trung bình") \
                or loc.get("post") not in ("An toàn", "Chưa xác định"):
            problems.append(f"values of {loc.get('file')}:{loc.get('start')}")
        lines = git_lines(case, loc.get("file", ""))
        if lines is None:
            problems.append(f"file missing on pre-patch commit: {loc.get('file')}")
        elif not (isinstance(loc.get("start"), int) and isinstance(loc.get("end"), int)
                  and 1 <= loc["start"] <= loc["end"] <= len(lines)):
            problems.append(f"span out of file: {loc.get('file')}:{loc.get('start')}-{loc.get('end')}")
    return problems


def overlap(a, b):
    return a["file"] == b["file"] and a["start"] <= b["end"] and b["start"] <= a["end"]


def main(args):
    cases = {c["case"]: c for c in json.loads((HERE / "cases.json").read_text(encoding="utf-8"))}
    first = {}
    for k in range(5):
        for record in json.loads((LABELS / f"batch-{k}.json").read_text(encoding="utf-8")):
            if record["case"] in first:
                sys.exit(f"duplicate label: {record['case']}")
            first[record["case"]] = record
    missing, unknown = sorted(set(cases) - set(first)), sorted(set(first) - set(cases))
    if missing or unknown:
        sys.exit(f"missing {missing} unknown {unknown}")
    problems = {name: p for name, record in first.items() if (p := check(record, cases[name]))}
    if "--spans" in args:
        for name, record in first.items():
            for loc in record.get("locations", []):
                lines = git_lines(cases[name], loc["file"]) or []
                text = " | ".join(line.strip() for line in lines[loc["start"] - 1:min(loc["end"], loc["start"] + 2)])
                print(f"{name} [{record['weakness_kind']}] {loc['file']}:{loc['start']}-{loc['end']} "
                      f"{loc['certainty']}/{loc['post']} :: {text[:220]}")

    sample = (LABELS / "review-sample.txt").read_text(encoding="utf-8").split()
    second = {r["case"]: r for r in json.loads((LABELS / "review-main.json").read_text(encoding="utf-8"))}
    agreement = []
    for name in sample:
        a, b = first[name], second[name]
        matched = [(la, lb) for la in a.get("locations", []) for lb in b.get("locations", []) if overlap(la, lb)]
        agreement.append({
            "case": name,
            "case_label": a["case_label"] == b["case_label"],
            "weakness_kind": a.get("weakness_kind") == b.get("weakness_kind"),
            "first_locations": len(a.get("locations", [])), "second_locations": len(b.get("locations", [])),
            "locations_of_second_found_by_first": sum(any(overlap(la, lb) for la in a.get("locations", []))
                                                      for lb in b.get("locations", [])),
            "certainty_of_matched": [la["certainty"] == lb["certainty"] for la, lb in matched],
            "post_of_matched": [la["post"] == lb["post"] for la, lb in matched],
            "first": {"case_label": a["case_label"], "kind": a.get("weakness_kind"),
                      "locations": [(l["file"], l["start"], l["end"], l["certainty"], l["post"]) for l in a.get("locations", [])]},
            "second": {"case_label": b["case_label"], "kind": b.get("weakness_kind"),
                       "locations": [(l["file"], l["start"], l["end"], l["certainty"], l["post"]) for l in b.get("locations", [])]},
        })
    summary = {
        "sample": len(sample),
        "case_label_agree": sum(r["case_label"] for r in agreement),
        "weakness_kind_agree": sum(r["weakness_kind"] for r in agreement),
        "second_locations": sum(r["second_locations"] for r in agreement),
        "second_locations_found_by_first": sum(r["locations_of_second_found_by_first"] for r in agreement),
        "first_locations": sum(r["first_locations"] for r in agreement),
        "matched_certainty_agree": f"{sum(sum(r['certainty_of_matched']) for r in agreement)}/"
                                   f"{sum(len(r['certainty_of_matched']) for r in agreement)}",
        "matched_post_agree": f"{sum(sum(r['post_of_matched']) for r in agreement)}/"
                              f"{sum(len(r['post_of_matched']) for r in agreement)}",
    }
    adjudication_path = LABELS / "adjudication.json"
    adjudication = json.loads(adjudication_path.read_text(encoding="utf-8")) if adjudication_path.exists() else {}
    final = []
    for name in cases:
        decision = adjudication.get(name)
        if decision is None:
            record = first[name]
        elif decision["final"] == "second":
            record = {**second[name], "adjudicated": decision["reason"]}
        elif decision["final"] == "first":
            record = {**first[name], "adjudicated": decision["reason"]}
        else:
            record = {**decision["final"], "case": name, "adjudicated": decision["reason"]}
        if (p := check(record, cases[name])):
            sys.exit(f"final label of {name} invalid: {p}")
        final.append(record)
    (HERE / "labels.json").write_text(json.dumps(final, indent=1, ensure_ascii=False), encoding="utf-8")
    counts = {lang: dict(Counter((r["case_label"], r.get("weakness_kind")) for r in final
                                 if cases[r["case"]]["language"] == lang)) for lang in ("python", "javascript")}
    review = {"first_label_problems": problems, "agreement_summary": summary, "agreement": agreement,
              "adjudication": adjudication, "final_counts": {k: {str(kk): v for kk, v in c.items()} for k, c in counts.items()}}
    (HERE / "label-review.json").write_text(json.dumps(review, indent=1, ensure_ascii=False), encoding="utf-8")
    print("problems", problems)
    print("agreement", json.dumps(summary, ensure_ascii=False))
    for r in agreement:
        if not (r["case_label"] and r["weakness_kind"] and r["locations_of_second_found_by_first"] == r["second_locations"]
                and all(r["certainty_of_matched"]) and all(r["post_of_matched"])):
            print("DIFF", json.dumps({k: r[k] for k in ("case", "first", "second")}, ensure_ascii=False))
    print("final", json.dumps(review["final_counts"], ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv[1:])
