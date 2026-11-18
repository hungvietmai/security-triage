"""Real stack: multi-cwe-v0.8 scans with one injected fault of the CWE-22 JavaScript pass each.

A second worker of the same image (container fault-worker-pt) listens on the queue "faults" with the
wrapper `codeql` of fault/ first on PATH. The wrapper calls the real CodeQL except for the one fault
named in fault/mode, and only for the analysis of the CWE-022 queries. Application code, profiles and
CodeQL are unchanged. The source is the stored six-family development snapshot.

    python artifacts/cwe22js-eval/pt_faults.py

multi-cwe-v0.8 has one CWE-22 family with a Python and a JavaScript member, both in a pass named
codeql-path-traversal; the wrapper faults the JavaScript one only. A clean scan is run first. Every
faulted scan is compared, by content, with it: the four other families and the Python units of the
CWE-22 family must be identical and still exported in the report and SARIF; the faulted pass must
say how its run ended and keep every alert it returned, in the review list, unsuppressed in SARIF.
Writes pt-faults-v08.json and pt-faults-v08.txt. Run from the repository root.
"""

import json
import subprocess
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
API = "http://127.0.0.1:8000/api/v1"
MODE = HERE / "fault" / "mode"
SNAPSHOT = json.loads((HERE / "dev-input" / "six-families-seed.json").read_text(encoding="utf-8"))["snapshot_sha256"]
FAULTS = ["none none", "pt-pass-fails javascript", "pt-pass-exits-nonzero javascript",
          "pt-pass-reports-incomplete javascript"]
OTHERS = ("command-injection", "sql-injection", "cross-site-scripting", "ssrf")
PT = "path-traversal"
PT_PASS = "codeql-path-traversal"
PROFILE = "multi-cwe-v0.8"
sys.path.insert(0, str(HERE))
from compare_v07 import v03, v05  # noqa: E402  (the content comparison helpers of P2b and section 24)


def get(path):
    return json.loads(urllib.request.urlopen(API + path, timeout=180).read())


def content(f):
    return (f["tool_pass"] or f["tool"], v03.unstaged(f["rule_id"]), f["file_path"], f["start_line"],
            f["start_column"], f["end_line"], f["end_column"])


def language_of(unit):
    return next(iter({f["language"] for f in unit["findings"]}))


def units_of(scan_id):
    found, offset = [], 0
    while True:
        page = get(f"/scans/{scan_id}/units?limit=100&offset={offset}")
        found += page["items"]
        offset += 100
        if offset >= page["total"]:
            return [get(f"/scans/{scan_id}/units/{unit['id']}") for unit in found]


def main():
    subprocess.run(["docker", "compose", "exec", "-T", "api", "mkdir", "-p", "/tmp/seed"], check=True)
    subprocess.run(["docker", "compose", "cp", str(ROOT / "artifacts" / "multi-cwe-p1b" / "seed_fault_scan.py"),
                    "api:/tmp/seed/seed_fault_scan.py"], check=True, capture_output=True)
    results, data = {}, {}
    for fault in FAULTS:
        MODE.write_text(fault + "\n", encoding="utf-8", newline="\n")
        seeded = subprocess.run(
            ["docker", "compose", "exec", "-T", "-e", "PYTHONPATH=/app", "api", "python",
             "/tmp/seed/seed_fault_scan.py", SNAPSHOT, PROFILE, fault.replace(" ", ":")],
            capture_output=True, text=True, encoding="utf-8", check=True)
        scan_id = json.loads(seeded.stdout.strip().splitlines()[-1])["scan"]
        for _ in range(1200):
            scan = get(f"/scans/{scan_id}")
            if scan["status"] not in {"queued", "running"}:
                break
            time.sleep(5)
        units = units_of(scan_id)
        report = get(f"/scans/{scan_id}/report")
        sarif = get(f"/scans/{scan_id}/report.sarif")
        data[fault] = {"scan": scan, "units": units, "report": report, "sarif": sarif}
        ours = [u for u in units if u["analysis_family"] == PT and language_of(u) == "javascript"]
        our_sarif = [r for run in sarif["runs"] if run["properties"]["language"] == "javascript"
                     for r in run["results"] if r["properties"]["securityTriage"]["analysisFamily"] == PT]
        results[fault] = {
            "scan": scan_id, "status": scan["status"], "error_message": scan["error_message"],
            "pt_tool_runs": sorted((run["language"], run["status"]) for run in scan["tool_runs"] if run["tool"] == PT_PASS),
            "cwe_22_families": [f["family"] for f in scan["families"] if f["cwe"] == "CWE-22"],
            "cwe_22_report_rows": [(row["language"], row["profile_id"], row["status"], row["candidates"])
                                   for f in report["families"] if f["family"] == PT for row in f["languages"]],
            "families": {f["family"]: {"runs": sorted((r["language"], r["status"], r["raw_findings"]) for r in f["runs"]),
                                       "units": f["units"], "review": f["review"], "filtered": f["filtered"],
                                       "held": f["held"]} for f in scan["families"]},
            "pt_units": dict(Counter(str((u["priority"], u["decision_id"], u["disposition"], u["evidence_state"],
                                          tuple(u["kept_because"]))) for u in ours)),
            "pt_alerts": len([f for u in ours for f in u["findings"]]),
            "pt_sarif_results": len(our_sarif),
            "pt_sarif_suppressed": sum("suppressions" in r for r in our_sarif),
            "findings_in_units": sum(len(u["findings"]) for u in units),
            "raw_alerts": report["stages"]["raw_alerts"],
            "sarif_results": sum(len(run["results"]) for run in sarif["runs"]),
            "units_mixing_families": sum({f["analysis_family"] for f in u["findings"]} != {u["analysis_family"]}
                                         for u in units),
        }
        print(fault, scan_id, scan["status"], results[fault]["pt_tool_runs"], flush=True)
    MODE.write_text("none none\n", encoding="utf-8", newline="\n")

    def alerts(scan):
        return Counter(content(f) for u in scan["units"]
                       if u["analysis_family"] == PT and language_of(u) == "javascript" for f in u["findings"])

    def python_cwe_22(scan):
        units = sorted(v03.unit_view(u) for u in scan["units"]
                       if u["analysis_family"] == PT and language_of(u) == "python")
        sarif = sorted(json.dumps(r, sort_keys=True) for run in scan["sarif"]["runs"]
                       if run["properties"]["language"] == "python" for r in run["results"]
                       if r["properties"]["securityTriage"]["analysisFamily"] == PT)
        rows = [row for f in scan["report"]["families"] if f["family"] == PT for row in f["languages"]
                if row["language"] == "python"]
        return units, sarif, rows

    clean = data["none none"]
    ok = True
    for fault, result in results.items():
        mine = data[fault]
        kind = fault.split()[0]
        result["other_families_equal_the_clean_scan"] = {
            family: (v03.family_units(mine, family) == v03.family_units(clean, family)
                     and v03.family_report(mine, family) == v03.family_report(clean, family)
                     and v05.sarif_of(mine, family) == v05.sarif_of(clean, family)
                     and v05.scan_family(mine, family) == v05.scan_family(clean, family))
            for family in OTHERS}
        result["python_cwe_22_equal_the_clean_scan"] = python_cwe_22(mine) == python_cwe_22(clean)
        result["python_cwe_22_units"] = len(python_cwe_22(mine)[0])
        result["pt_alerts_equal_clean"] = alerts(mine) == alerts(clean)
        runs = dict(result["pt_tool_runs"])
        units = Counter((u["decision_id"], u["evidence_state"], tuple(u["kept_because"]))
                        for u in mine["units"] if u["analysis_family"] == PT and language_of(u) == "javascript")
        conserved = (result["findings_in_units"] == result["raw_alerts"] == result["sarif_results"]
                     and result["units_mixing_families"] == 0 and result["pt_sarif_suppressed"] == 0
                     and result["pt_sarif_results"] == result["pt_alerts"])
        others = (all(result["other_families_equal_the_clean_scan"].values())
                  and result["python_cwe_22_equal_the_clean_scan"] and result["python_cwe_22_units"] > 0)
        js_units = [u for u in mine["units"] if u["analysis_family"] == PT and language_of(u) == "javascript"]
        in_review = all(u["disposition"] == "review" for u in js_units)
        one = result["cwe_22_families"] == [PT] and runs.get("python") == "completed"
        if kind == "none":
            passed = result["status"] == "completed" and conserved and result["pt_alerts"] > 0 and one
        elif kind == "pt-pass-fails":
            passed = runs.get("javascript") == "failed" and not alerts(mine)
        elif kind == "pt-pass-exits-nonzero":
            passed = (runs.get("javascript") == "failed" and result["pt_alerts_equal_clean"]
                      and set(units) == {("F10_FAMILY_NOT_RANKED", "unavailable", ("family_not_ranked",))})
        else:
            passed = (runs.get("javascript") == "partial" and result["pt_alerts_equal_clean"]
                      and set(units) == {("K10_DETECTED_KEPT", "unavailable",
                                          ("run_incomplete", "no_filter_condition_for_family"))})
        if kind != "none":
            passed = passed and result["status"] == "partial" and others and conserved and in_review and one
        result["passed"] = passed
        ok &= passed
    lines = []
    for fault, result in results.items():
        lines.append(f"== injected fault: {fault}")
        lines += [f"   {key}: {value}" for key, value in result.items()]
    lines.append("ALL PASS" if ok else "SOME FAIL")
    (HERE / "pt-faults-v08.json").write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    (HERE / "pt-faults-v08.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
