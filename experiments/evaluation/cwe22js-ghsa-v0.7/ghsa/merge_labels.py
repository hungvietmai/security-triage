"""Merge the labelers' files of one split.

    python -I artifacts/cwe22js-eval/ghsa/merge_labels.py sites SPLIT
    python -I artifacts/cwe22js-eval/ghsa/merge_labels.py units SPLIT

sites: labels/sites-SPLIT-1-*.json (labeler 1, every case) and labels/sites-SPLIT-2-*.json (labeler 2,
a subset) -> sites-SPLIT.json (labeler 1's records, the ones scoring uses) and
sites-SPLIT-agreement.json (on the cases labeled twice: case label, weakness kind and site spans).
units: labels/units-SPLIT-A-*.json and labels/units-SPLIT-B-*.json -> unit-labels-SPLIT.json (every row
of both labelers, with its labeler) and unit-agreement-SPLIT.json. Every unit of unit-selection-SPLIT
must be labeled by A, and every unit given to B by B.
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LABELS = {"Có lỗi", "An toàn", "Chưa xác định"}


def rows(pattern):
    found = []
    for path in sorted((HERE / "labels").glob(pattern)):
        found += json.loads(path.read_text(encoding="utf-8"))
    return found


def sites(split):
    first = {r["case"]: r for r in rows(f"sites-{split}-1-*.json")}
    second = {r["case"]: r for r in rows(f"sites-{split}-2-*.json")}
    cases = [c["case"] for c in json.loads((HERE / f"cases-{split}.json").read_bytes())["cases"]]
    missing = sorted(set(cases) - set(first))
    if missing:
        raise SystemExit(f"labeler 1 has no record for {missing}")

    def spans(record):
        return sorted((s["file"], s["pre_line"], s["pre_end_line"]) for s in record.get("sites", []))

    agreement = []
    for case in sorted(set(first) & set(second)):
        a, b = first[case], second[case]
        agreement.append({"case": case, "same": (a["case_label"], a["weakness_kind"], spans(a))
                          == (b["case_label"], b["weakness_kind"], spans(b)),
                          "a": [a["case_label"], a["weakness_kind"], spans(a)],
                          "b": [b["case_label"], b["weakness_kind"], spans(b)]})
    (HERE / f"sites-{split}.json").write_bytes(json.dumps(
        {"cases": [first[c] for c in cases]}, indent=1, ensure_ascii=False).encode())
    (HERE / f"sites-{split}-agreement.json").write_bytes(json.dumps(
        {"compared": len(agreement), "same": sum(r["same"] for r in agreement), "rows": agreement},
        indent=1, ensure_ascii=False).encode())
    print("sites", len(cases), "compared", len(agreement), "same", sum(r["same"] for r in agreement))


def units(split):
    selection = json.loads((HERE / f"unit-selection-{split}.json").read_bytes())
    a = rows(f"units-{split}-A-*.json")
    b = rows(f"units-{split}-B-*.json")
    for row, who in [(r, "A") for r in a] + [(r, "B") for r in b]:
        if row["label"] not in LABELS:
            raise SystemExit(f"{who}: label {row['label']!r} of {row['key']}")
        row["labeler"] = who
    if sorted(r["key"] for r in a) != sorted(selection["units"]):
        raise SystemExit("labeler A did not label exactly the selected units")
    if sorted(r["key"] for r in b) != sorted(selection["labeler_B"]):
        raise SystemExit("labeler B did not label exactly its units")
    first = {r["key"]: r["label"] for r in a}
    compared = [{"key": r["key"], "a": first[r["key"]], "b": r["label"]} for r in b]
    (HERE / f"unit-labels-{split}.json").write_bytes(json.dumps({"labels": a + b}, indent=1, ensure_ascii=False).encode())
    (HERE / f"unit-agreement-{split}.json").write_bytes(json.dumps(
        {"compared": len(compared), "same": sum(r["a"] == r["b"] for r in compared), "rows": compared},
        indent=1, ensure_ascii=False).encode())
    print("units", len(a), "second labeler", len(b), "same", sum(r["a"] == r["b"] for r in compared))


if __name__ == "__main__":
    {"sites": sites, "units": units}[sys.argv[1]](sys.argv[2])
