"""Check the figures of the multi-family extension against the stored result files.

The thesis (docs/thesis/chuong-3-thuc-nghiem.md, section 3.3.4 (a), (c) and (d)) cites these figures.
Each one is recomputed here from the byte copies in this folder and compared with the cited value.

    python -X utf8 -I experiments/evaluation/multi-cwe-extension/check_figures.py [--artifacts=DIR]

With --artifacts=DIR (the original artifacts/ folder, not tracked by Git) the script also checks the
hash of every original against SOURCES.sha256 and the one figure whose file is not copied here
(the PyGoat interface scan, which holds snippets of PyGoat's code). Exit status 1 on any mismatch.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(rel):
    return json.loads((HERE / rel).read_text(encoding="utf-8"))


def frac(numerator, denominator):
    return f"{numerator}/{denominator}"


def figures():
    """Yield (section, figure, computed value, cited value, source file)."""
    # (a) acceptance of the full five-family scan, multi-cwe-v0.6
    src = "cwe918-eval/compare-v06.json"
    compare = load(src)
    yield "a", "sources where the four old families equal multi-cwe-v0.5", \
        frac(sum(1 for v in compare.values() if v["passed"]), len(compare)), "8/8", src

    src = "cwe918-eval/ssrf-faults.json"
    injected = {k: v for k, v in load(src).items() if k != "none none"}
    unchanged = sum(1 for v in injected.values()
                    if v["passed"] and all(v["other_families_equal_the_clean_scan"].values()))
    yield "a", "fault-injected CWE-918 runs with the four old families unchanged", \
        frac(unchanged, len(injected)), "9/9", src

    src = "cwe918-eval/ssrf-timeout.json"
    timeout = load(src)
    yield "a", "CWE-918 Python run stopped at its 600 s limit, four old families unchanged", \
        str(timeout["stopped_at_pass_limit"] and all(timeout["other_families_equal_clean"].values())), "True", src

    src = "cwe918-eval/compare-standalone.json"
    runs = [v for v in load(src)["sources"].values() if v.get("ssrf_run")]
    yield "a", "language runs compared with standalone CodeQL", str(len(runs)), "15", src
    yield "a", "CWE-918 alerts equal to standalone CodeQL", \
        frac(sum(v["app_alerts"] for v in runs if v["equal"]), sum(v["standalone_alerts"] for v in runs)), "13/13", src

    src = "cwe918-eval/sarif-preserved-v06.json"
    preserved = load(src)
    yield "a", "merged SARIF results / stored alerts over the eight v0.6 scans", \
        frac(sum(v["results"] for v in preserved.values()), sum(v["stored"] for v in preserved.values())), "288/288", src

    src = "cwe918-eval/timing.json"
    timing = load(src)["sources"]
    cold = {"five-families", "four-families"}  # the first two scans after the worker was rebuilt
    warm = [v["v06_wall"] - v["v05_wall"] for k, v in timing.items() if k not in cold]
    first = [timing[k]["v06_wall"] - timing[k]["v05_wall"] for k in sorted(cold)]
    yield "a", "seconds added per scan, compile cache warm (six sources)", \
        f"{min(warm):.1f}-{max(warm):.1f}", "5.5-12.3", src
    yield "a", "seconds added per scan, first two scans after rebuilding the worker", \
        f"{min(first):.1f}-{max(first):.1f}", "459.5-462.0", src

    # (c) CWE-89, review items reduced by merging
    src = "multi-cwe-p2b/measure.json"
    p2b = load(src)
    py, js = p2b["python"], p2b["javascript"]
    true_cases, false_cases = py["cases"]["true"], py["cases"]["false"]
    yield "c", "E1 alerts -> review items (multi-cwe-v0.3)", \
        f"{py['merged']['raw_alerts']}->{py['merged']['review_units']}", "28->22", src
    for tool, cited in (("codeql", "0/5"), ("semgrep", "5/5"), ("bandit", "5/5")):
        yield "c", f"E1 vulnerable cases reported by {tool}", frac(len(py[tool]["true_cases_flagged"]), true_cases), cited, src
    for tool, cited in (("semgrep", "0/11"), ("bandit", "11/11")):
        yield "c", f"E1 safe cases reported by {tool}", \
            frac(len(py[tool]["false_cases_flagged (verified false alerts)"]), false_cases), cited, src
    sql_sites = len(js["sql_sites"])
    yield "c", "E2 scan status", js["status"], "partial", src
    for tool, cited in (("codeql", "2/2"), ("semgrep", "2/2")):
        yield "c", f"E2 SQL sites reported by {tool}", frac(js[tool]["sql_sites_flagged"], sql_sites), cited, src
    yield "c", "E2 review items", str(js["merged"]["review_units"]), "25", src

    src = "cwe89-eval/sven-measure-file.json"
    sven = load(src)
    two, three = sven["units"]["codeql+semgrep"], sven["units"]["codeql+semgrep+bandit"]
    yield "c", "E3 review items in labeled ranges, CodeQL+Semgrep -> +Bandit (multi-cwe-v0.3)", \
        f"{two['units_in_labeled_ranges']}->{three['units_in_labeled_ranges']}", "193->343", src
    yield "c", "E3 cases", str(sven["cases"]), "174", src

    src = "cwe89-eval/merge/measure.json"
    merge = load(src)
    v1, v2 = merge["rows"]["v1"], merge["rows"]["v2"]
    yield "c", "E3 positive / negative cases Bandit adds over CodeQL+Semgrep", \
        f"{merge['bandit_only_positive_cases']}/{merge['bandit_only_negative_cases']}", "45/20", src
    yield "c", "E3 review items Bandit adds in labeled ranges (old merge)", \
        str(merge["added_by_bandit"]["v1"]["units_in_labeled_ranges"]), "150", src
    yield "c", "alerts replayed (multi-cwe-v0.4)", str(v2["alerts"]), "1268", src
    yield "c", "review items in labeled ranges, old -> new merge (after deviation D1)", \
        f"{v1['units_in_labeled_ranges']}->{v2['units_in_labeled_ranges']}", "343->306", src
    yield "c", "review items, whole set, old -> new merge (after deviation D1)", \
        f"{v1['units']}->{v2['units']}", "833->731", src
    yield "c", "positive / negative cases reported, new merge", \
        f"{v2['positives_flagged']}/{v2['negatives_flagged']}", "171/24", src
    yield "c", "Bandit-only positive cases still in the review list", \
        frac(merge["bandit_only_positive_cases_still_in_review_list"], merge["bandit_only_positive_cases"]), "45/45", src
    yield "c", "B608 alerts linked to an execution call", str(merge["b608_linked"]), "102", src

    src = "cwe89-eval/merge/measure-frozen.json"
    frozen = load(src)["rows"]
    yield "c", "new merge as frozen, before the D1 fix: labeled / whole set", \
        f"{frozen['v2']['units_in_labeled_ranges']}/{frozen['v2']['units']}", "322/775", src

    src = "cwe89-eval/merge/link-review.md"
    review = (HERE / src).read_text(encoding="utf-8")
    verdicts = re.findall(r"^\| \d+ \|.*\| (đúng|sai|chưa xác định) \|$", review, re.M)
    yield "c", "hand-checked links correct / sampled", frac(verdicts.count("đúng"), len(verdicts)), "60/60", src

    # (d) CWE-79
    src = "cwe79-eval/ossf-measure.json"
    ossf = load(src)
    every, scans = ossf["all"], ossf["scans"]
    yield "d", "E4 cases selected", str(every["cases"]), "49", src
    yield "d", "E4 detected / measured", frac(every["positives_detected"], every["pre_completed"]), "14/41", src
    yield "d", "E4 patched locations still reported / measured", \
        frac(every["negatives_reported"], every["negatives_measured"]), "1/41", src
    yield "d", "E4 review items / commits selected", f"{scans['xss_units_total']}/{scans['distinct']}", "387/87", src
    scanned = scans["by_state"]["completed"] + scans["by_state"]["partial"]
    yield "d", "E4 commits with the CWE-79 family measured / not measured", f"{scanned}/{scans['by_state']['acquisition_failed']}", "79/8", src

    src = "cwe79-eval/semgrep-xss/score.json"
    score = load(src)
    main, both = score["main_neither_failed"], score["sensitivity_both_completed"]
    yield "d", "E5 CodeQL detected / cases (registered main table)", \
        frac(main["positives_confirmed"]["codeql"], main["positives_confirmed"]["cases"]), "2/60", src
    yield "d", "E5 cases with a partial run", str(len(score["partial_or_failed"])), "23", src
    yield "d", "E5 CodeQL detected / cases, both tools completed", \
        frac(both["positives_confirmed"]["codeql"], both["positives_confirmed"]["cases"]), "2/37", src
    decision = main["decision"]
    yield "d", "E5 cases only Semgrep finds, confirmed", str(decision["gain"]), "9", src
    yield "d", "E5 review items Semgrep adds after merging", str(decision["added_units"]), "5157", src
    yield "d", "E5 added review items per added case / registered threshold", \
        f"{decision['added_units_per_added_case']:.0f}/{decision['threshold']}", "573/20", src
    yield "d", "E5 Semgrep integrated", str(decision["integrate"]), "False", src

    src = "cwe79-eval/semgrep-xss/rules.json"
    yield "d", "E5 Semgrep community rules", str(len(load(src))), "36", src


def check_originals(artifacts):
    problems = []
    for line in (HERE / "SOURCES.sha256").read_text(encoding="utf-8").splitlines():
        digest, name = line.split(maxsplit=1)
        original = artifacts / Path(name).relative_to("artifacts")
        if hashlib.sha256(original.read_bytes()).hexdigest() != digest:
            problems.append(f"original changed: {name}")
    ui = json.loads((artifacts / "cwe918-eval" / "ui-v06" / "pygoat.json").read_text(encoding="utf-8"))
    sarif_results = sum(len(run.get("results", [])) for run in ui["sarif"]["runs"])
    value = f"{ui['scan']['status']} {ui['scan']['profile']} units={len(ui['units'])} sarif={sarif_results}"
    if value != "completed multi-cwe-v0.6 units=16 sarif=26":
        problems.append(f"PyGoat interface scan: {value}")
    return problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifacts", type=Path, help="the original artifacts/ folder")
    args = parser.parse_args()
    rows = list(figures())
    print("| 3.3.4 | Figure | Recomputed | Cited | File |")
    print("|---|---|---|---|---|")
    mismatches = 0
    for section, figure, value, cited, src in rows:
        ok = value == cited
        mismatches += not ok
        print(f"| ({section}) | {figure} | {value} | {cited}{'' if ok else ' **MISMATCH**'} | `{src}` |")
    problems = check_originals(args.artifacts) if args.artifacts else []
    for problem in problems:
        print(problem)
    print(f"\n{len(rows) - mismatches}/{len(rows)} figures match"
          + (f"; originals: {len(problems)} problem(s)" if args.artifacts else ""))
    return 1 if mismatches or problems else 0


if __name__ == "__main__":
    sys.exit(main())
