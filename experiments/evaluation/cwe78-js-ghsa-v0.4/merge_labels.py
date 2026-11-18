"""Merge the labelers' answers into sites.json and candidate-labels.json.

    python -I artifacts/cwe78-js-eval/ghsa/merge_labels.py sites      # labels/sites-*.json
    python -I artifacts/cwe78-js-eval/ghsa/merge_labels.py candidates # labels/candidates-*.json

`sites`: every file labels/sites-<labeler>-*.json holds a list of case records (LABELING.md part
1). The first labeler's record of each case goes to sites.json; records of a second labeler are
compared with it in sites-agreement.json and never overwrite it.

`candidates`: every file labels/candidates-<labeler>-*.json holds a list of unit labels (LABELING.md
part 2). All rows go to candidate-labels.json, one per labeler and unit; nothing is reconciled
here. Fails on a label outside the three values, a unit labeled twice by one labeler, or a selected
unit with no label from labeler A.
"""

import glob
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
LABELS = ("Có lỗi", "An toàn", "Chưa xác định")


def sites():
    records = {}
    for path in sorted(glob.glob(str(HERE / "labels" / "sites-*.json"))):
        labeler = Path(path).stem.split("-")[1]
        for record in json.loads(Path(path).read_text(encoding="utf-8")):
            records.setdefault(record["case"], {})[labeler] = record
    cases = [c["case"] for c in json.loads((HERE / "cases.json").read_bytes())["cases"]]
    missing = [c for c in cases if c not in records]
    if missing:
        raise SystemExit(f"cases without a site record: {missing[:5]}")
    first = {}
    agreement = []
    for case in cases:
        by = records[case]
        labeler = sorted(by)[0]
        first[case] = {**by[labeler], "labeler": labeler}
        if len(by) > 1:
            a, b = (by[name] for name in sorted(by)[:2])
            key = lambda r: (r["case_label"], r["weakness_kind"], sorted((s["file"], s["pre_line"]) for s in r.get("sites", [])))  # noqa: E731
            agreement.append({"case": case, "labelers": sorted(by)[:2], "same": key(a) == key(b),
                              "a": key(a), "b": key(b)})
    (HERE / "sites.json").write_text(json.dumps({"cases": [first[c] for c in cases]}, indent=1, ensure_ascii=False),
                                     encoding="utf-8")
    (HERE / "sites-agreement.json").write_text(json.dumps({
        "compared": len(agreement), "same": sum(1 for row in agreement if row["same"]), "rows": agreement},
        indent=1, ensure_ascii=False), encoding="utf-8")
    print("sites", len(first), "compared", len(agreement), "same", sum(1 for r in agreement if r["same"]))


def candidates():
    selection = json.loads((HERE / "candidate-selection.json").read_bytes())
    rows, seen = [], set()
    for path in sorted(glob.glob(str(HERE / "labels" / "candidates-*.json"))):
        labeler = Path(path).stem.split("-")[1]
        for row in json.loads(Path(path).read_text(encoding="utf-8")):
            if row["label"] not in LABELS:
                raise SystemExit(f"label outside the three values: {row}")
            if (labeler, row["key"]) in seen:
                raise SystemExit(f"{labeler} labeled {row['key']} twice")
            seen.add((labeler, row["key"]))
            rows.append({**row, "labeler": labeler})
    labeled_by_a = {key for name, key in seen if name == "A"}
    missing = [key for key in selection["labeler_A"] if key not in labeled_by_a]
    if missing:
        raise SystemExit(f"selected units without a label from A: {missing[:5]}")
    (HERE / "candidate-labels.json").write_text(json.dumps({"labels": rows}, indent=1, ensure_ascii=False),
                                                encoding="utf-8")
    print("rows", len(rows), dict(Counter((r["labeler"], r["label"]) for r in rows)))


if __name__ == "__main__":
    {"sites": sites, "candidates": candidates}[sys.argv[1]]()
