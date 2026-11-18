"""Score rule G6 on a measured set: review items before and after, filtered items by label, checks and repos.

    python -I artifacts/cwe22js-eval/rule/score_g6.py MEASURE_DIR CASES_JSON ARCHIVE_DIR LABELS_JSON OUT_JSON

MEASURE_DIR holds the outputs of measure_g6.py; LABELS_JSON the reviewer's answers keyed by unit
(`<case>|<role>|<path>|<line>:<column>`, as make_packets_g6.py writes them). A snapshot is in the main table
when its scan completed or was partial with results, on the pinned bytes, and both JavaScript CWE-22 passes
(`codeql-path-traversal`, `codeql-evidence-path-traversal`) completed; any other snapshot is an unfinished run,
reported apart, never in the main table. Three stages on the same output: CodeQL alone (the JavaScript
path-traversal results of the export), after merging (the units), after filtering (the units left in review).
A filtered unit labeled `An toàn` is filtered correctly; labeled `Có lỗi` or `Chưa xác định`, wrongly; without a
label, it is reported as unlabeled and counts as not correct. Checks: `checks.signature` of the multer
configurations the unit's evidence message names, read from the pinned archive; copies count once.
"""

import io
import json
import re
import statistics
import sys
import tarfile
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
PASSES = ("codeql-path-traversal", "codeql-evidence-path-traversal")


def configs_of(message, texts):
    sys.path.insert(0, str(HERE))
    import checks  # noqa: E402

    places = re.findall(r"([^\s,:]+):(\d+)", message.split("multer configurations:", 1)[-1])
    out = []
    for path, line in places:
        lines = texts.get(path, "").splitlines()
        if lines:
            out.append(checks.call_text(lines, int(line)))
    return checks.signature(out) if out else None


def archive_texts(archive):
    texts = {}
    with tarfile.open(fileobj=io.BytesIO(archive.read_bytes()), mode="r:gz") as bundle:
        for item in bundle:
            if item.isfile() and "node_modules" not in item.name.split("/") and \
                    item.name.lower().endswith((".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")):
                texts[item.name.split("/", 1)[1]] = bundle.extractfile(item).read().decode("utf-8", errors="replace")
    return texts


def main(measure_dir, cases_json, archive_dir, labels_json, out_json):
    cases = {c["case"]: c for c in json.loads(Path(cases_json).read_text(encoding="utf-8"))["cases"]}
    labels = json.loads(Path(labels_json).read_text(encoding="utf-8")) if Path(labels_json).exists() else {}
    main_rows, unfinished = [], []
    totals = defaultdict(int)
    filtered_rows, seconds = [], defaultdict(list)
    for manifest_path in sorted(Path(measure_dir).glob("*/*/manifest.json")):
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        case, role = manifest["case"], manifest["role"]
        steps = manifest.get("steps") or {}
        finished = (manifest["scan_status"] in ("completed", "partial") and manifest.get("pinned_bytes")
                    and all((steps.get(p) or {}).get("status") == "completed" for p in PASSES))
        folder = manifest_path.parent
        units = json.loads((folder / "units.json").read_text(encoding="utf-8")) if (folder / "units.json").exists() else []
        units = [u for u in units if any(f.get("language") == "javascript" for f in u.get("findings", []))]
        row = {"case": case, "role": role, "scan_status": manifest["scan_status"],
               "pinned_bytes": manifest.get("pinned_bytes"),
               "passes": {p: (steps.get(p) or {}).get("status") for p in PASSES}, "units": len(units)}
        if not finished:
            row["filtered"] = sum(u["disposition"] == "filtered" for u in units)
            unfinished.append(row)
            continue
        sarif = json.loads((folder / "report.sarif").read_text(encoding="utf-8"))
        alone = sum(1 for run in sarif["runs"] if run["properties"].get("language") == "javascript"
                    for r in run["results"] if r["properties"]["securityTriage"]["analysisFamily"] == "path-traversal")
        texts = None
        row.update({"codeql_alone": alone, "after_merge": len(units),
                    "after_filter": sum(u["disposition"] == "review" for u in units)})
        for p in PASSES:
            if (steps.get(p) or {}).get("seconds") is not None:
                seconds[p].append(steps[p]["seconds"])
        seconds["wall"].append(manifest["wall_seconds"])
        for unit in units:
            key = f"{case}|{role}|{unit['path']}|{unit['start_line']}:{unit['start_column']}"
            label = (labels.get(key) or {}).get("label") or None
            totals[("review" if unit["disposition"] == "review" else "filtered", label)] += 1
            if unit["disposition"] == "filtered":
                if texts is None:
                    texts = archive_texts(Path(archive_dir) / cases[case]["snapshots"][role]["archive"])
                evidence = (unit["adjudication"].get("evidence") or [{}])[0]
                filtered_rows.append({"unit": key, "repository": cases[case]["repository"], "label": label,
                                      "rule": unit["filter_rule"],
                                      "check": configs_of(evidence.get("message") or "", texts)})
        main_rows.append(row)
    correct = [r for r in filtered_rows if r["label"] == "An toàn"]
    wrong = [r for r in filtered_rows if r["label"] in ("Có lỗi", "Chưa xác định")]
    unlabeled = [r for r in filtered_rows if r["label"] is None]
    checks_correct = {r["check"] for r in correct}
    repos_correct = {r["repository"] for r in correct}
    pairs = {(r["check"], r["repository"]) for r in correct}
    two_checks_two_repos = any(a[0] != b[0] and a[1] != b[1] for a in pairs for b in pairs)
    result = {
        "main_table": {
            "snapshots": len(main_rows),
            "codeql_alone": sum(r["codeql_alone"] for r in main_rows),
            "after_merge": sum(r["after_merge"] for r in main_rows),
            "after_filter": sum(r["after_filter"] for r in main_rows),
            "filtered": len(filtered_rows),
            "filtered_correct": {"items": len(correct), "independent_checks": len(checks_correct),
                                 "repositories": len(repos_correct)},
            "filtered_wrong": len(wrong), "filtered_unlabeled": len(unlabeled),
            "kept_by_label": {str(label): n for (where, label), n in sorted(totals.items(), key=str) if where == "review"},
            "seconds": {k: {"total": round(sum(v), 1), "median": round(statistics.median(v), 1), "n": len(v)}
                        for k, v in seconds.items() if v},
            "threshold_two_checks_in_two_repositories": two_checks_two_repos,
            "threshold_no_wrong_filter": not wrong and not unlabeled,
        },
        "old_criterion": {"filtered_correct_items": len(correct), "repositories": len(repos_correct)},
        "unfinished_runs": unfinished,
        "snapshots": main_rows,
        "filtered_units": filtered_rows,
    }
    Path(out_json).write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result["main_table"], indent=1, ensure_ascii=False))
    print("unfinished:", len(unfinished))


if __name__ == "__main__":
    main(*sys.argv[1:6])
