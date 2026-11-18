"""Compare the multi-cwe-v0.8 and multi-cwe-v0.7 scans of the development snapshots with CWE-22 JS alerts.

    python -X utf8 -I artifacts/cwe22js-eval/ghsa/compare_dev_v08.py

Development data only. For each snapshot of runs-development-v08/, with the stored multi-cwe-v0.7 scan
of the same pinned bytes in runs-development/:
  candidates   the JavaScript CWE-22 candidates of v0.8 (family path-traversal) equal v0.7's
               (family path-traversal-js) by place, decision, reason, evidence state and alert count;
  exported     the exported SARIF results of those alerts are equal, in a JavaScript run, apart from
               the family and the pass name;
  raw SARIF    the results the pass stored (codeql-path-traversal-js in v0.7, codeql-path-traversal in
               v0.8, JavaScript), read from the application's storage, are equal;
  one family   CWE-22 is one family in the v0.8 report; the other families' candidates are equal.
Writes compare-dev-v08.json.
"""

import json
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
KEYS = ("path", "start_line", "sink_kind", "tools", "priority", "disposition", "filter_rule", "filter_rules",
        "reason", "raw_alerts", "cwe", "evidence_state")


def load(path):
    return json.loads(path.read_bytes())


def candidates(report, family, language=None):
    return sorted(json.dumps({k: c[k] for k in KEYS}, sort_keys=True, ensure_ascii=False)
                  for c in report["candidates"] if c["analysis_family"] == family
                  and (language is None or c.get("language") == language))


def exported(sarif, family):
    rows = []
    for run in sarif["runs"]:
        if run["properties"]["language"] != "javascript":
            continue
        for r in run["results"]:
            triage = r["properties"]["securityTriage"]
            if triage["analysisFamily"] == family:
                # The family name is part of the unit identity (unitKey, unitIds, candidateKey) by design.
                rest = {k: v for k, v in triage.items()
                        if k not in ("analysisFamily", "unitIds", "unitKey", "candidateKey")}
                rows.append(json.dumps({"result": {k: v for k, v in r.items() if k != "properties"}, "triage": rest},
                                       sort_keys=True, ensure_ascii=False))
    return sorted(rows)


def main():
    pairs, rows = [], []
    for folder in sorted((HERE / "runs-development-v08").glob("*/*")):
        old = HERE / "runs-development" / folder.parent.name / folder.name
        new_manifest, old_manifest = load(folder / "manifest.json"), load(old / "manifest.json")
        pairs += [f"{old_manifest['scan_id']}:codeql-path-traversal-js:javascript",
                  f"{new_manifest['scan_id']}:codeql-path-traversal:javascript"]
        rows.append((folder, old, new_manifest, old_manifest))
    raw = json.loads(subprocess.run(
        ["docker", "compose", "exec", "-T", "-e", f"PAIRS={','.join(pairs)}", "worker", "python", "-"],
        input=(HERE.parent / "raw_sarif_in_worker.py").read_bytes(), capture_output=True, check=True, cwd=ROOT,
    ).stdout)
    out = []
    for folder, old, new_manifest, old_manifest in rows:
        new_report, old_report = load(folder / "report.json"), load(old / "report.json")
        new_sarif, old_sarif = load(folder / "report.sarif"), load(old / "report.sarif")
        raw_old = raw[f"{old_manifest['scan_id']}:codeql-path-traversal-js:javascript"]
        raw_new = raw[f"{new_manifest['scan_id']}:codeql-path-traversal:javascript"]
        others = sorted({c["analysis_family"] for c in old_report["candidates"]} - {"path-traversal-js", "path-traversal"})
        row = {
            "snapshot": f"{folder.parent.name}/{folder.name}",
            "pinned": [old_manifest["pinned_bytes"], new_manifest["pinned_bytes"]],
            "status": [old_manifest["scan_status"], new_manifest["scan_status"]],
            "js_cwe_22_candidates": len(candidates(new_report, "path-traversal", "javascript")),
            "candidates_equal": candidates(old_report, "path-traversal-js") == candidates(new_report, "path-traversal", "javascript"),
            "python_cwe_22_equal": candidates(old_report, "path-traversal") == candidates(new_report, "path-traversal", "python"),
            "other_families_equal": all(candidates(old_report, f) == candidates(new_report, f) for f in others),
            "exported_equal": exported(old_sarif, "path-traversal-js") == exported(new_sarif, "path-traversal"),
            "raw_sarif_equal": (raw_old["results"] is not None
                                and sorted(json.dumps(r, sort_keys=True) for r in raw_old["results"])
                                == sorted(json.dumps(r, sort_keys=True) for r in raw_new["results"] or [])),
            "raw_pass_status": [raw_old["status"], raw_new["status"]],
            "one_cwe_22_family": [f["family"] for f in new_report["families"] if f["cwe"] == "CWE-22"] in ([], ["path-traversal"]),
            "filtered": sum(c["disposition"] == "filtered" for c in new_report["candidates"]
                            if c["analysis_family"] == "path-traversal" and c.get("language") == "javascript"),
        }
        row["passed"] = (all(row["pinned"]) and row["status"][0] == row["status"][1] and row["candidates_equal"]
                         and row["python_cwe_22_equal"] and row["other_families_equal"] and row["exported_equal"]
                         and row["raw_sarif_equal"] and row["one_cwe_22_family"] and row["filtered"] == 0)
        out.append(row)
    result = {"snapshots": len(out), "js_cwe_22_candidates": sum(r["js_cwe_22_candidates"] for r in out),
              "all_passed": all(r["passed"] for r in out), "rows": out}
    (HERE / "compare-dev-v08.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print({k: v for k, v in result.items() if k != "rows"})
    for r in out:
        print(r["snapshot"], "PASS" if r["passed"] else "FAIL", r["js_cwe_22_candidates"], r["status"], r["raw_pass_status"])


if __name__ == "__main__":
    main()
