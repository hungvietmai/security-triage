"""Rebuild the final tables of the CWE-918 GHSA measurement from the stored outputs of this folder.

    python -X utf8 -I experiments/evaluation/cwe918-ghsa-v0.6/rebuild_tables.py [--out=DIR]

Reads only files kept in this folder: score.json (written by the frozen score.py from the runs; it
carries the labels it scored), source/sources.json, posthoc-review.json and dataflow-review.json. It needs neither the
snapshot archives nor the CodeQL runs, which stay outside the repository. It applies the reporting
rules of PROTOCOL-GHSA-SSRF.md section 7 as amended (PROTOCOL-GHSA-SSRF-AMENDMENT-1.md sections 3, 7
and 8; deviation D1): question 2 by location, review units over every run of the case language,
seconds per language of the run. Writes tables.json and tables.md (default: this folder) and prints
the markdown. Standard library only.
"""

import json
import statistics
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
LANGS = ("python", "javascript")
NAMES = {"python": "Python", "javascript": "JavaScript/TypeScript"}


def load(name):
    return json.loads((HERE / name).read_text(encoding="utf-8"))


def stat(values):
    values = list(values)
    return {"n": len(values), "median": round(statistics.median(values), 1) if values else None,
            "total": round(sum(values), 1)}


def build():
    rows = load("score.json")["cases"]
    sources = {r["case"]: r["source"] for r in load("source/sources.json")}
    posthoc = load("posthoc-review.json")
    dataflow = load("dataflow-review.json")
    tables = {}
    seconds = {lang: {"create": [], "analyze": []} for lang in LANGS}
    run_status = {lang: Counter() for lang in LANGS}
    for row in rows:
        for side in ("pre", "post"):
            for lang, s in row["seconds"][side].items():
                if "codeql-create" in s:
                    seconds[lang]["create"].append(s["codeql-create"])
                if "codeql" in s:
                    seconds[lang]["analyze"].append(s["codeql"])
            run_status[row["language"]][row["status"][side]] += 1
    for lang in LANGS:
        mine = [r for r in rows if r["language"] == lang]
        scope = [r for r in mine if r["case_label"] == "labeled" and r["weakness_kind"] == "request_sink"]
        complete = [r for r in scope if r["stratum"] == "complete"]
        partial = [r for r in scope if r["stratum"] == "partial"]
        detected = [r for r in complete if r["detected"]]
        q2 = Counter()
        for r in detected:
            for loc in r["locations"]:
                if loc["pre"] == "Có lỗi" and loc["detected"]:
                    state = ("unmappable" if loc["post_reported"] is None else
                             "still_reported" if loc["post_reported"] else "not_reported")
                    q2[f"{loc['post']} | {loc['mapping']} | {state}"] += 1
        # Commits whose analysis produced results; a failed run (angular-cli) has no units.
        measured = [r for r in mine if r["status"]["pre"] in ("completed", "partial")]
        units = {side: sum(r["units"][side] for r in measured) for side in ("pre", "post")}
        at_labels = {side: sum(r["units_at_labels"][side] for r in measured) for side in ("pre", "post")}
        by_source = {}
        for r in scope:
            entry = by_source.setdefault(sources[r["case"]], {"detected": 0, "complete": 0, "in_scope": 0})
            entry["in_scope"] += 1
            entry["complete"] += r["stratum"] == "complete"
            entry["detected"] += r["stratum"] == "complete" and r["detected"]
        separated = Counter()
        for r in mine:
            if r in scope:
                continue
            reason = "chưa xác định" if r["case_label"] != "labeled" else r["weakness_kind"]
            separated[f"{reason} | {'cặp hoàn tất' if r['stratum'] == 'complete' else r['status']['pre']}"] += 1
        causes = Counter(f"{m['cause'].split('.')[0]} | {m['status']}" for m in posthoc["missed"] if m["language"] == lang)
        tables[lang] = {
            "advisories": len(mine),
            "eligible_request_sink": len(scope),
            "complete_pairs": len(complete),
            "partial_pairs": len(partial),
            "detected": len(detected),
            "missed_complete": len(complete) - len(detected),
            "question1": f"{len(detected)}/{len(complete)}",
            "question1_all_advisories": f"{sum(any(loc['detected'] for loc in r['locations']) for r in mine)}/{len(mine)}",
            "question2_detected_locations": dict(sorted(q2.items())),
            "run_status_case_language": dict(run_status[lang]),
            "review_units": {"pre": units["pre"], "post": units["post"],
                             "pre_at_labels": at_labels["pre"], "pre_unclassified": units["pre"] - at_labels["pre"],
                             "pre_commits_measured": len(measured),
                             "pre_commits_with_units": sum(r["units"]["pre"] > 0 for r in measured)},
            "other_language_units_pre": sum(v["units"] for r in mine for v in r["other_language"]["pre"].values()),
            "detection_by_source": {k: f"{v['detected']}/{v['complete']} (in scope {v['in_scope']})"
                                    for k, v in sorted(by_source.items())},
            "separated_cases": dict(sorted(separated.items())),
            "missed_causes": dict(sorted(causes.items())),
        }
    total_detected = sum(tables[l]["detected"] for l in LANGS)
    total_complete = sum(tables[l]["complete_pairs"] for l in LANGS)
    tables["both_languages"] = {"question1": f"{total_detected}/{total_complete}",
                                "verified_missed_causes": sum(m["status"] == "đã xác minh" for m in posthoc["missed"]),
                                "undetected_reviewed": len(posthoc["missed"]),
                                "dataflow": dict(Counter(f"{d['pre']}/{d['post']}" for d in dataflow))}
    tables["seconds_by_run_language"] = {lang: {k: stat(v) for k, v in s.items()} for lang, s in seconds.items()}
    return tables


def markdown(t):
    lines = ["| | " + " | ".join(NAMES[l] for l in LANGS) + " |", "|---|---|---|"]

    def row(label, f):
        lines.append(f"| {label} | " + " | ".join(str(f(t[l])) for l in LANGS) + " |")

    row("Advisory", lambda x: x["advisories"])
    row("Ca đủ điều kiện (`request_sink` có nhãn)", lambda x: x["eligible_request_sink"])
    row("Cặp đo hoàn tất / dở", lambda x: f"{x['complete_pairs']} / {x['partial_pairs']}")
    row("Câu 1: phát hiện / bỏ sót (cặp hoàn tất)", lambda x: f"{x['detected']} / {x['missed_complete']}")
    row("Câu 1 trên tổng số advisory", lambda x: x["question1_all_advisories"])
    row("Câu 2: vị trí được phát hiện, sau bản vá", lambda x: x["question2_detected_locations"])
    row("Câu 3: mục rà trước bản vá (ở vị trí có nhãn / chưa phân loại)",
        lambda x: f"{x['review_units']['pre']} ({x['review_units']['pre_at_labels']} / {x['review_units']['pre_unclassified']}) "
                  f"trên {x['review_units']['pre_commits_measured']} commit")
    row("Mục rà sau bản vá", lambda x: x["review_units"]["post"])
    row("Phát hiện theo nguồn URL", lambda x: x["detection_by_source"])
    row("Ca ngoài phạm vi chính", lambda x: x["separated_cases"])
    row("Nguyên nhân bỏ sót (rà sau đo)", lambda x: x["missed_causes"])
    s = t["seconds_by_run_language"]
    lines.append("| Thời gian mỗi lượt, tạo DB / phân tích (trung vị, theo ngôn ngữ của lượt) | "
                 + " | ".join(f"{s[l]['create']['median']} s / {s[l]['analyze']['median']} s ({s[l]['create']['n']} lượt)"
                              for l in LANGS) + " |")
    lines.append("")
    lines.append(f"Hai ngôn ngữ: phát hiện {t['both_languages']['question1']} cặp đo hoàn tất; "
                 f"{t['both_languages']['verified_missed_causes']}/{t['both_languages']['undetected_reviewed']} "
                 f"ca không phát hiện có nguyên nhân đã xác minh; đường dữ liệu {t['both_languages']['dataflow']}.")
    return "\n".join(lines) + "\n"


def main(args):
    options = dict(a[2:].split("=", 1) for a in args if a.startswith("--"))
    out = Path(options.get("out", HERE))
    tables = build()
    out.mkdir(parents=True, exist_ok=True)
    (out / "tables.json").write_text(json.dumps(tables, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    text = markdown(tables)
    (out / "tables.md").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main(sys.argv[1:])
