"""multi-cwe-v0.7 against the multi-cwe-v0.6 baseline on the same snapshots (unlabeled sources).

    python artifacts/cwe22js-eval/compare_v07.py [--new=DIR] [--out=PREFIX] NAME...

Baseline: baseline-v06/NAME.json, v0.6 scanned on the worker image of the G5 round's tree
(security-triage-worker:v06-g5tree) before any change of this round. New: dev-v07/NAME.json (v0.7,
new image). Control: dev-v06-new-image/NAME.json (v0.6 on the new image). six-families was stored on
the new image, so its baseline is the control. Findings are compared by content with the helpers of
compare_v05 (section 24): CodeQL's code flows and related locations as sets.

Checks, for each source:
1. the five families of v0.6 (command-injection, path-traversal, sql-injection, cross-site-scripting,
   ssrf) equal the baseline, in v0.7 and in the control;
2. path-traversal-js: every alert is one of the two pinned rules, from the pass
   codeql-path-traversal-js, of JavaScript/TypeScript, in exactly one unit of its family, in the main
   review list, not filtered, mapped to CWE-22; the SARIF exports each of them, unsuppressed;
3. every result of the scan is in exactly one unit.

Writes PREFIX.json and PREFIX.txt (default compare-v07).
"""

import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
_spec = importlib.util.spec_from_file_location("compare_v05", ROOT / "artifacts" / "cwe79-eval" / "compare_v05.py")
v05 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v05)
v03 = v05.v03
OLD = ("command-injection", "path-traversal", "sql-injection", "cross-site-scripting", "ssrf")
PT = "path-traversal-js"
PT_PASS = "codeql-path-traversal-js"
RULES = {"js/path-injection", "js/zipslip"}
JS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")


def same_families(old, new, families=OLD):
    return {family: {"units": len(v03.family_units(new, family)),
                     "equal": (v03.family_units(old, family) == v03.family_units(new, family)
                               and v03.family_report(old, family) == v03.family_report(new, family)
                               and v05.sarif_of(old, family) == v05.sarif_of(new, family)
                               and v05.scan_family(old, family) == v05.scan_family(new, family)),
                     "sarif_code_flows_in_order": v03.sarif_of(old, family) == v03.sarif_of(new, family)}
            for family in families}


def pt_view(data):
    units = [u for u in data["units"] if u["analysis_family"] == PT]
    alerts = [f for u in units for f in u["findings"]]
    sarif = [r for run in data["sarif"]["runs"] for r in run["results"]
             if r["properties"]["securityTriage"]["analysisFamily"] == PT]
    stored = Counter((f["rule_id"], f["file_path"], f["start_line"], f["start_column"],
                      f["end_line"] if f["end_line"] is not None else f["start_line"], f["end_column"],
                      tuple(f["cwe_ids"])) for f in alerts)
    exported = Counter()
    for r in sarif:
        region = r["locations"][0]["physicalLocation"]["region"]
        triage = r["properties"]["securityTriage"]
        exported[(r["ruleId"], r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                  region.get("startLine"), region.get("startColumn"),
                  region.get("endLine", region.get("startLine")), region.get("endColumn"),
                  tuple(triage["reportedCwes"]))] += 1
    family = v05.scan_family(data, PT)
    return {
        "family_status": sorted((run["language"], run["status"]) for run in family["runs"]) if family else None,
        "alerts": len(alerts),
        "units": len(units),
        "rules": dict(Counter(f["rule_id"] for f in alerts)),
        "files": dict(Counter(f["file_path"] for f in alerts)),
        "locations": sorted((f["rule_id"], f["file_path"], f["start_line"]) for f in alerts),
        "decisions": {str(k): v for k, v in Counter(
            (u["priority"], u["decision_id"], u["disposition"], u["evidence_state"]) for u in units).items()},
        "checks": {
            "pinned_rules_only": {f["rule_id"] for f in alerts} <= RULES,
            "from_the_new_pass_only": {f["tool_pass"] for f in alerts} <= {PT_PASS},
            "javascript_only": all(f["file_path"].lower().endswith(JS) for f in alerts),
            "mapped_cwes": all(f["mapped_cwes"] == ["CWE-22"] for f in alerts),
            "all_in_review_list": all(u["disposition"] == "review" for u in units),
            "none_filtered": not any(u["filter_rule"] for u in units),
            "sarif_exports_every_alert": stored == exported and len(sarif) == len(alerts),
            "sarif_unsuppressed": not any("suppressions" in r for r in sarif),
            "sarif_family_cwe": all(r["properties"]["securityTriage"]["cwe"] == "CWE-22" for r in sarif),
        },
    }


def main(args):
    options = dict(arg[2:].split("=", 1) for arg in args if arg.startswith("--"))
    new_dir, prefix = options.get("new", "dev-v07"), options.get("out", "compare-v07")
    control_dir = options.get("control", "dev-v06-new-image")
    ok, rows = True, {}
    for name in [arg for arg in args if not arg.startswith("--")]:
        control = v03.load(HERE / control_dir / f"{name}.json")
        baseline_file = HERE / "baseline-v06" / f"{name}.json"
        base = v03.load(baseline_file) if baseline_file.is_file() else control
        new = v03.load(HERE / new_dir / f"{name}.json")
        assert (base["scan"]["profile"], new["scan"]["profile"], control["scan"]["profile"]) == (
            "multi-cwe-v0.6", "multi-cwe-v0.7", "multi-cwe-v0.6")
        row = {
            "baseline_is_the_control": not baseline_file.is_file(),
            "scans": {"baseline_v06": base["scan"]["id"], "v07": new["scan"]["id"],
                      "v06_new_image": control["scan"]["id"]},
            "same_snapshot": len({d["scan"]["snapshot"]["sha256"] for d in (base, new, control)}) == 1,
            "snapshot_sha256": base["scan"]["snapshot"]["sha256"],
            "status": {"baseline_v06": base["scan"]["status"], "v07": new["scan"]["status"],
                       "v06_new_image": control["scan"]["status"]},
            "v07_vs_baseline": same_families(base, new),
            "v06_new_image_vs_baseline": same_families(base, control),
            "path_traversal_js": pt_view(new),
            "every_result_once": {"v07": v05.every_result_once(new),
                                  "v06_new_image": v05.every_result_once(control)},
        }
        row["passed"] = (row["same_snapshot"]
                         and all(v["equal"] for v in row["v07_vs_baseline"].values())
                         and all(v["equal"] for v in row["v06_new_image_vs_baseline"].values())
                         and row["status"]["baseline_v06"] == row["status"]["v06_new_image"]
                         and all(row["path_traversal_js"]["checks"].values())
                         and all(row["every_result_once"].values()))
        ok &= row["passed"]
        rows[name] = row
    (HERE / f"{prefix}.json").write_text(json.dumps(rows, indent=1, ensure_ascii=False), encoding="utf-8")
    lines = []
    for n, r in rows.items():
        lines.append(f"{n}: {'PASS' if r['passed'] else 'FAIL'} status {r['status']}"
                     + (" (baseline = control)" if r["baseline_is_the_control"] else ""))
        lines.append(f"   v0.7 vs baseline: {r['v07_vs_baseline']}")
        lines.append(f"   v0.6 new image vs baseline: {r['v06_new_image_vs_baseline']}")
        x = r["path_traversal_js"]
        lines.append(f"   path-traversal-js: status {x['family_status']} alerts {x['alerts']} units {x['units']} "
                     f"rules {x['rules']} files {x['files']} decisions {x['decisions']}")
        lines.append(f"   locations {x['locations']}")
        lines.append(f"   checks {x['checks']} every_result_once {r['every_result_once']}")
    lines.append("ALL PASS" if ok else "SOME FAIL")
    (HERE / f"{prefix}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return ok


if __name__ == "__main__":
    sys.exit(0 if main(sys.argv[1:]) else 1)
