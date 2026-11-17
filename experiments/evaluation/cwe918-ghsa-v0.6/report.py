"""Supplementary report of the CWE-918 GHSA measurement (amendment 1, sections 3, 7 and 8). No tool runs.

    python -X utf8 -I artifacts/cwe918-eval/ghsa/report.py [--base=DIR]

Reads score.json (written by the frozen score.py), cases.json, labels.json, source/sources.json and
the stored runs. Never changes a label or a result of score.py; computes, per language:

1. location-level answer to question 2 (patched locations of detected cases still reported), split by
   post-patch label and by mapping, and the locations that cannot be mapped (amendment 1, section 8);
2. both denominators of question 1, the status of all advisories, the separately reported cases by
   reason and measured status, and detection by URL source (amendment 1, section 3);
3. review units of every run of the case language, per commit side and run status, plus the units of
   the other language (amendment 1, section 8);
4. seconds per language of the run (not of the case), database creation and analysis apart;
5. the material of the data-flow check (amendment 1, section 7): for every alert at a labeled location
   before the fix, and every alert at a mapped location after it, the source and path steps CodeQL
   recorded in the SARIF, with the code of each step.

Writes report.json, report.txt and dataflow-material.txt.
"""

import io
import json
import statistics
import sys
import tarfile
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES = {"python": {"py/full-ssrf", "py/partial-ssrf"}, "javascript": {"js/request-forgery"}}
LANGS = ("python", "javascript")


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


class Archive:
    def __init__(self, path):
        self.path, self.bundle = path, None

    def lines(self, file):
        if self.bundle is None:
            if not Path(self.path).exists():
                return []
            self.bundle = tarfile.open(fileobj=io.BytesIO(Path(self.path).read_bytes()), mode="r:gz")
        try:
            return self.bundle.extractfile(self.bundle.getmember("src/" + file)).read().decode(
                "utf-8", errors="replace").splitlines()
        except KeyError:
            return []


def stat(values):
    values = list(values)
    return {"n": len(values), "median": round(statistics.median(values), 1) if values else None,
            "total": round(sum(values), 1)}


def sarif_results(run_dir, language):
    path = run_dir / language / "codeql.sarif"
    if not path.exists():
        return []
    out = []
    for run in load(path)["runs"]:
        for result in run.get("results", []):
            loc = result["locations"][0]["physicalLocation"]
            steps = []
            for flow in result.get("codeFlows", []):
                for thread in flow.get("threadFlows", []):
                    steps.append([(s["location"]["physicalLocation"]["artifactLocation"]["uri"],
                                   s["location"]["physicalLocation"]["region"]["startLine"])
                                  for s in thread["locations"]])
            sources = [(r["physicalLocation"]["artifactLocation"]["uri"], r["physicalLocation"]["region"]["startLine"])
                       for r in result.get("relatedLocations", []) if r.get("message", {}).get("text")]
            out.append({"rule": result["ruleId"], "file": loc["artifactLocation"]["uri"],
                        "line": loc["region"]["startLine"], "message": result["message"]["text"],
                        "sources": sources, "paths": steps})
    return out


def main(args):
    options = dict(arg[2:].split("=", 1) for arg in args if arg.startswith("--"))
    base = Path(options.get("base", HERE))
    score = load(base / "score.json")
    cases = {c["case"]: c for c in load(base / "cases.json")}
    labels = {r["case"]: r for r in load(base / "labels.json")}
    sources = ({r["case"]: r["source"] for r in load(base / "source" / "sources.json")}
               if (base / "source" / "sources.json").exists() else {})
    rows = {r["case"]: r for r in score["cases"]}
    report, text, material = {}, [], []

    def names(case):
        c = cases[case]
        if "jobs" in c:
            return c["jobs"]
        return {side: f"{c['repository'].replace('/', '__')}@{c[side + '_commit']}" for side in ("pre", "post")}

    def archive(case, side):
        c = cases[case]
        return base / (c["archives"][side] if "archives" in c else f"archives/{names(case)[side]}.tgz")

    for language in LANGS:
        mine = [r for r in score["cases"] if r["language"] == language]
        main_scope = [r for r in mine if r["case_label"] == "labeled" and r["weakness_kind"] == "request_sink"]
        complete = [r for r in main_scope if r["stratum"] == "complete"]
        detected = [r for r in complete if r["detected"]]
        # 1. Question 2 by location.
        q2 = Counter()
        for r in detected:
            for loc in r["locations"]:
                if loc["pre"] != "Có lỗi":
                    continue
                key = "unmappable" if loc["post_reported"] is None else ("reported" if loc["post_reported"] else "not_reported")
                q2[(loc["post"], loc["mapping"], key)] += 1
                q2[("all", key)] += 1
                q2[(loc["post"], key)] += 1
                q2[("detected_location" if loc["detected"] else "undetected_location", key)] += 1
        # 2. Denominators, status of every advisory, separated cases, detection by source.
        any_hit = [r for r in mine if any(loc["detected"] for loc in r["locations"])
                   and r["status"]["pre"] in ("completed", "partial", "failed")]
        status_rows = [{"case": r["case"], "label": r["case_label"], "kind": r["weakness_kind"],
                        "source": sources.get(r["case"], "chưa xác định"), "stratum": r["stratum"],
                        "status": r["status"], "alert_at_labeled_location": any(loc["detected"] for loc in r["locations"]),
                        "post_reported": r["post_reported"]} for r in mine]
        separated = Counter()
        for r in mine:
            if r in main_scope:
                continue
            reason = "chưa xác định" if r["case_label"] != "labeled" else r["weakness_kind"]
            separated[(reason, "đo được" if r["stratum"] == "complete" else "không đủ cặp hoàn tất")] += 1
        by_source = defaultdict(lambda: [0, 0, 0])
        for r in main_scope:
            entry = by_source[sources.get(r["case"], "chưa xác định")]
            entry[0] += r["stratum"] == "complete" and r["detected"]
            entry[1] += r["stratum"] == "complete"
            entry[2] += 1
        # 3. Review units over every run of the case language, by side and status.
        units = {side: Counter() for side in ("pre", "post")}
        unclassified = {side: Counter() for side in ("pre", "post")}
        other_units = {side: Counter() for side in ("pre", "post")}
        for r in mine:
            for side in ("pre", "post"):
                units[side][r["status"][side]] += r["units"][side]
                unclassified[side][r["status"][side]] += r["units_unclassified"][side]
                for lang, v in r["other_language"][side].items():
                    other_units[side][f"{lang}:{v['status']}"] += v["units"]
        report[language] = {
            "advisories": len(mine), "main_scope": len(main_scope), "complete_pairs_main_scope": len(complete),
            "detected": len(detected), "missed": len(complete) - len(detected),
            "question1_main_scope": f"{len(detected)}/{len(complete)} complete pairs ({len(main_scope)} cases in scope)",
            "question1_all_advisories": f"{len(any_hit)}/{len(mine)} advisories with an alert at a labeled location",
            "question2_locations": {" | ".join(k) if isinstance(k, tuple) else k: v for k, v in sorted(q2.items())},
            "detection_by_source": {k: f"{v[0]}/{v[1]} (in scope {v[2]})" for k, v in sorted(by_source.items())},
            "separated": {" | ".join(k): v for k, v in sorted(separated.items())},
            "units_by_side_and_status": {s: dict(units[s]) for s in units},
            "unclassified_by_side_and_status": {s: dict(unclassified[s]) for s in unclassified},
            "other_language_units": {s: dict(other_units[s]) for s in other_units},
            "status_of_all": status_rows,
        }
    # 4. Seconds per language of the run, over every run of the measurement.
    seconds = {lang: {"create": [], "analyze": [], "total": [], "status": Counter()} for lang in LANGS}
    for case in cases:
        for side in ("pre", "post"):
            path = base / "runs" / names(case)[side] / "result.json"
            if not path.exists():
                continue
            for lang, run in load(path).get("languages", {}).items():
                steps = {p["step"]: p["seconds"] for p in run.get("processes", [])}
                seconds[lang]["status"][run["status"]] += 1
                seconds[lang]["total"].append(run["seconds"])
                if "codeql-create" in steps:
                    seconds[lang]["create"].append(steps["codeql-create"])
                if "codeql" in steps:
                    seconds[lang]["analyze"].append(steps["codeql"])
    report["seconds_by_run_language"] = {lang: {k: (dict(v) if k == "status" else stat(v)) for k, v in s.items()}
                                         for lang, s in seconds.items()}
    # 5. Data-flow material for detected locations (pre) and still-reported mapped locations (post).
    for case, r in rows.items():
        if not (r["case_label"] == "labeled" and r["weakness_kind"] == "request_sink" and r["detected"]):
            continue
        language = r["language"]
        for side in ("pre", "post"):
            run_dir = base / "runs" / names(case)[side]
            alerts = sarif_results(run_dir, language)
            arch = Archive(archive(case, side))
            for loc in r["locations"]:
                lines = range(loc["start"], loc["end"] + 1) if side == "pre" else (loc["post_lines"] or [])
                hits = [a for a in alerts if a["rule"] in RULES[language] and a["file"] == loc["file"] and a["line"] in lines]
                if not hits:
                    continue
                entry = {"case": case, "side": side, "file": loc["file"], "span": [loc["start"], loc["end"]],
                         "post_label": loc["post"], "alerts": []}
                for a in hits:
                    entry["alerts"].append({"rule": a["rule"], "line": a["line"], "message": a["message"],
                                            "sources": [(f, n, (arch.lines(f)[n - 1].strip()[:140] if 0 < n <= len(arch.lines(f)) else ""))
                                                        for f, n in a["sources"]],
                                            "paths": [[(f, n, (arch.lines(f)[n - 1].strip()[:120] if 0 < n <= len(arch.lines(f)) else ""))
                                                       for f, n in path] for path in a["paths"]]})
                material.append(entry)
    for language in LANGS:
        rep = report[language]
        text.append(f"== {language}: " + json.dumps({k: v for k, v in rep.items() if k != "status_of_all"}, ensure_ascii=False))
    text.append("== seconds: " + json.dumps(report["seconds_by_run_language"], ensure_ascii=False))
    (base / "report.json").write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    (base / "report.txt").write_text("\n".join(text) + "\n", encoding="utf-8")
    lines_out = []
    for e in material:
        lines_out.append(f"## {e['case']} [{e['side']}] {e['file']}:{e['span']} post_label={e['post_label']}")
        for a in e["alerts"]:
            lines_out.append(f"   {a['rule']} line {a['line']}: {a['message'][:160]}")
            for f, n, code in a["sources"]:
                lines_out.append(f"     source {f}:{n} | {code}")
            for i, path in enumerate(a["paths"]):
                lines_out.append(f"     path {i + 1}: " + " -> ".join(f"{f}:{n}" for f, n, _ in path))
                seen = set()
                for f, n, code in path[:14]:
                    if (f, n) not in seen:
                        seen.add((f, n))
                        lines_out.append(f"        {f}:{n} | {code}")
    (base / "dataflow-material.txt").write_text("\n".join(lines_out) + "\n", encoding="utf-8")
    print("\n".join(text))
    print(len(material), "data-flow entries")


if __name__ == "__main__":
    main(sys.argv[1:])
