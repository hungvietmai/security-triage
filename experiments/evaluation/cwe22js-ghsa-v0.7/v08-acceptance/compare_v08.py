"""Compare multi-cwe-v0.8 with multi-cwe-v0.7 on the unlabeled development sources, read through the API.

    python -X utf8 -I artifacts/cwe22js-eval/compare_v08.py [--old=DIR] [--new=DIR] [--out=PREFIX] NAME...

Old: dev-v07/NAME.json (multi-cwe-v0.7, read when it was scanned). New: dev-v08/NAME.json (v0.8).
For every source:
  other families     command-injection, sql-injection, cross-site-scripting and ssrf: units, report
                     row, SARIF results and scan record equal, apart from keys this round added;
  CWE-22, Python     the units of path-traversal from Python runs equal v0.7's, with their SARIF;
  CWE-22, JS/TS      the units of path-traversal from JavaScript runs hold what v0.7's
                     path-traversal-js units hold: rule, place, message, CWE tags, the raw SARIF
                     result of every alert, the decision (priority, rule, disposition, reason,
                     evidence state); the exported SARIF results are the same, in a run of the same
                     language; only family-named keys differ (the unit's identity names its family);
                     related locations are compared as sets, as since P2b;
  one family         the scan and its report show CWE-22 once, with one run and one report row per
                     language and that language's member profile.
Writes PREFIX.json and PREFIX.txt (default compare-v08).
"""

import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
_spec = importlib.util.spec_from_file_location("compare_v05", ROOT / "artifacts" / "cwe79-eval" / "compare_v05.py")
v05 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v05)
v03 = v05.v03
OTHER = ("command-injection", "sql-injection", "cross-site-scripting", "ssrf")
FAMILY, OLD_JS = "path-traversal", "path-traversal-js"
MEMBERS = {"python": "path-traversal-v0.2", "javascript": "path-traversal-js-v0.2"}
RUN_ADDED = {"profile_id", "profile_sha256", "units", "review", "filtered", "held"}


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def scan_family(data, family):
    entry = v05.scan_family(data, family)
    if entry is None:
        return None
    return {**entry, "runs": [{k: v for k, v in run.items() if k not in RUN_ADDED} for run in entry["runs"]]}


def report_family(data, family):
    entry = v03.family_report(data, family)
    return None if entry is None else {k: v for k, v in entry.items() if k != "languages"}


def language_of(unit):
    languages = {f["language"] for f in unit["findings"]}
    assert len(languages) == 1, languages
    return next(iter(languages))


def units_in(data, family, language):
    return [u for u in data["units"] if u["analysis_family"] == family and language_of(u) == language]


def js_view(unit):
    """A JavaScript CWE-22 unit without the keys that carry its family's name."""
    return json.dumps({
        "path": unit["path"], "start_line": unit["start_line"], "sink_kind": unit["sink_kind"],
        "priority": unit["priority"], "decision_id": unit["decision_id"], "disposition": unit["disposition"],
        "filter_rule": unit["filter_rule"], "reason": unit["reason"], "kept_because": unit["kept_because"],
        "evidence_state": unit["evidence_state"], "tools": unit["tools"],
        "findings": sorted(
            json.dumps({k: f[k] for k in ("tool", "language", "rule_id", "raw_rule_id", "file_path", "start_line",
                                          "end_line", "start_column", "end_column", "message", "cwe_ids",
                                          "mapped_cwes", "family_status", "family_basis", "raw_result")},
                       sort_keys=True, ensure_ascii=False)
            for f in unit["findings"]),
    }, sort_keys=True, ensure_ascii=False)


def exported(data, family, language):
    rows = []
    for run in data["sarif"]["runs"]:
        if run["properties"]["language"] != language:
            continue
        for r in run["results"]:
            triage = r["properties"]["securityTriage"]
            if triage["analysisFamily"] != family:
                continue
            # The family's name is in its unit's identity (unitKey, unitIds, candidateKey) by design.
            rest = {k: v for k, v in triage.items()
                    if k not in ("analysisFamily", "unitIds", "unitKey", "candidateKey")}
            body = {k: v for k, v in r.items() if k != "properties"}
            # CodeQL does not always write relatedLocations in one order (vulpy, P2b): compare as sets.
            rows.append(json.dumps({"result": v05._flows_as_sets(v03.related_as_sets(body)), "triage": rest},
                                   sort_keys=True, ensure_ascii=False))
    return sorted(rows)


def one_family(data, languages):
    families = [f for f in data["scan"]["families"] if f["cwe"] == "CWE-22"]
    reported = [f for f in data["report"]["families"] if f["cwe"] == "CWE-22"]
    if not families:
        return {"ok": not languages, "families": [], "report": []}
    runs = {run["language"]: run["profile_id"] for run in families[0]["runs"]}
    rows = {row["language"]: row["profile_id"] for row in reported[0]["languages"]} if reported else {}
    candidates = {(c["language"], c["profile_id"]) for c in data["report"]["candidates"]
                  if c["analysis_family"] == FAMILY}
    return {
        "ok": ([f["family"] for f in families] == [FAMILY] and len(reported) <= 1
               and runs == {lang: MEMBERS[lang] for lang in runs}
               and set(rows) <= set(runs) and all(rows[lang] == MEMBERS[lang] for lang in rows)
               and candidates <= {(lang, MEMBERS[lang]) for lang in runs}),
        "families": [f["family"] for f in families], "report": [f["family"] for f in reported],
        "runs": runs, "report_rows": rows, "profile_id": families[0]["profile_id"],
    }


def main(args):
    options = dict(a[2:].split("=", 1) for a in args if a.startswith("--"))
    names = [a for a in args if not a.startswith("--")]
    old_dir, new_dir = HERE / options.get("old", "dev-v07"), HERE / options.get("new", "dev-v08")
    prefix = options.get("out", "compare-v08")
    rows = {}
    for name in names:
        old, new = load(old_dir / f"{name}.json"), load(new_dir / f"{name}.json")
        others = {family: (v03.family_units(old, family) == v03.family_units(new, family)
                           and report_family(old, family) == report_family(new, family)
                           and v05.sarif_of(old, family) == v05.sarif_of(new, family)
                           and scan_family(old, family) == scan_family(new, family))
                  for family in OTHER}
        python_old, python_new = units_in(old, FAMILY, "python"), units_in(new, FAMILY, "python")
        js_old, js_new = units_in(old, OLD_JS, "javascript"), units_in(new, FAMILY, "javascript")
        languages = sorted({lang for lang, units in (("python", python_new), ("javascript", js_new)) if units}
                           | {run["language"] for f in new["scan"]["families"] if f["family"] == FAMILY
                              for run in f["runs"]})
        row = {
            "scans": {"v07": old["scan"]["id"], "v08": new["scan"]["id"]},
            "status": [old["scan"]["status"], new["scan"]["status"]],
            "other_families_equal": others,
            "python_cwe_22": {"units": len(python_new),
                              "equal": (sorted(map(v03.unit_view, python_old)) == sorted(map(v03.unit_view, python_new))
                                        and exported(old, FAMILY, "python") == exported(new, FAMILY, "python"))},
            "javascript_cwe_22": {"units": len(js_new), "alerts": sum(len(u["findings"]) for u in js_new),
                                  "equal": sorted(map(js_view, js_old)) == sorted(map(js_view, js_new)),
                                  "sarif_equal": exported(old, OLD_JS, "javascript") == exported(new, FAMILY, "javascript"),
                                  "filtered": sum(u["disposition"] == "filtered" for u in js_new)},
            "one_cwe_22_family": one_family(new, languages),
            "no_family_path_traversal_js": not any(f["family"] == OLD_JS for f in new["scan"]["families"]),
            "every_result_once": v05.every_result_once(new),
        }
        row["passed"] = (row["status"][0] == row["status"][1] and all(others.values())
                         and row["python_cwe_22"]["equal"] and row["javascript_cwe_22"]["equal"]
                         and row["javascript_cwe_22"]["sarif_equal"] and row["javascript_cwe_22"]["filtered"] == 0
                         and row["one_cwe_22_family"]["ok"] and row["no_family_path_traversal_js"]
                         and row["every_result_once"])
        rows[name] = row
    result = {"rows": rows, "all_passed": all(r["passed"] for r in rows.values())}
    (HERE / f"{prefix}.json").write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    lines = [f"{name}: {'PASS' if r['passed'] else 'FAIL'} status {r['status']} python {r['python_cwe_22']} "
             f"js {r['javascript_cwe_22']} one {r['one_cwe_22_family']} others {r['other_families_equal']}"
             for name, r in rows.items()]
    lines.append("ALL PASS" if result["all_passed"] else "SOME FAILED")
    (HERE / f"{prefix}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main(sys.argv[1:])
