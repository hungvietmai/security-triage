"""Regression of profile v0.3 and comparison with v0.4 through the running application.

    python experiments/evaluation/js-evidence-v0.4/regression.py collect <out-dir>
    python experiments/evaluation/js-evidence-v0.4/regression.py compare <out-dir> [--json OUT]

`collect` scans each development source of SOURCES once with command-injection-v0.3 and once with
command-injection-v0.4 through ../collect_report.py (development data only). `compare` checks:

1. v0.3 after the code change gives the saved v0.3 export of js-matching-v0.3: the same candidates
   (path, start line, sink kind, tools, priority, disposition, filter rules);
2. v0.4 differs from v0.3 only by rule G5: removing G5 from each candidate's filter rules gives the
   v0.3 disposition, and nothing else changes;
3. the merged SARIF of each scan keeps every original alert: one result per raw alert of the report
   (stage `raw_alerts`), each with its candidate key.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MATCHING = HERE.parent / "js-matching-v0.3"
NEW_RULE = "G5_JS_CONSTANT_OR_NUMERIC_COMMAND"
SOURCES = ["killport_1.0.1", "nodemon_3.1.14", "arpping_2.0.0", "freespace_1.0.4", "node-notifier_10.0.1",
           "git-parse_1.0.4"]
PROFILES = ("command-injection-v0.3", "command-injection-v0.4")


def source_of(identifier):
    for source in json.loads((MATCHING / "sources.json").read_bytes())["sources"]:
        if source["id"] == identifier:
            return source
    raise SystemExit(f"unknown source {identifier}")


def collect(out):
    for identifier in SOURCES:
        source = source_of(identifier)
        for profile in PROFILES:
            folder = out / profile / identifier
            if folder.exists():
                continue
            done = subprocess.run([sys.executable, str(HERE.parent / "collect_report.py"), str(folder), profile, "npm",
                                   source["package"], source["version"]], capture_output=True, text=True,
                                  encoding="utf-8")
            print(identifier, profile, done.returncode, (done.stdout + done.stderr).strip()[-200:], flush=True)


def candidates(report):
    return sorted(
        (c["path"], c["start_line"] or 0, c["sink_kind"] or "", tuple(c["tools"]), c["priority"], c["disposition"],
         tuple(c.get("filter_rules") or []))
        for c in report["candidates"]
    )


def sarif_keeps_every_alert(folder):
    report = json.loads((folder / "report.json").read_bytes())
    sarif = json.loads((folder / "report.sarif").read_bytes())
    results = [r for run in sarif["runs"] for r in run.get("results", [])]
    keyed = all(r.get("properties", {}).get("securityTriage", {}).get("candidateKey") for r in results)
    return {"raw_alerts": report["stages"]["raw_alerts"], "sarif_results": len(results), "all_keyed": keyed,
            "ok": report["stages"]["raw_alerts"] == len(results) and keyed}


def compare(out):
    rows = []
    for identifier in SOURCES:
        saved = json.loads((MATCHING / "inputs" / identifier / "report.json").read_bytes())
        v03 = json.loads((out / PROFILES[0] / identifier / "report.json").read_bytes())
        v04 = json.loads((out / PROFILES[1] / identifier / "report.json").read_bytes())
        same_as_saved = candidates(v03) == candidates(saved)
        by_key = lambda r: {(c["path"], c["start_line"], c["sink_kind"], tuple(c["tools"])): c for c in r["candidates"]}  # noqa: E731
        old, new = by_key(v03), by_key(v04)
        differences, g5 = [], 0
        for key in sorted(set(old) | set(new), key=str):
            a, b = old.get(key), new.get(key)
            if a is None or b is None:
                differences.append(f"{key}: only in {'v0.4' if a is None else 'v0.3'}")
                continue
            rules = [r for r in b.get("filter_rules") or [] if r != NEW_RULE]
            g5 += NEW_RULE in (b.get("filter_rules") or [])
            if rules != list(a.get("filter_rules") or []) or ("filtered" if rules else "review") != a["disposition"] \
                    or a["priority"] != b["priority"]:
                differences.append(f"{key}: v0.3 {a['disposition']} {a.get('filter_rules')} / v0.4 {b['disposition']} {b.get('filter_rules')}")
        rows.append({
            "source": identifier,
            "status": [v03["status"], v04["status"]],
            "profile_sha256": [v03["profile_sha256"], v04["profile_sha256"]],
            "v03_equals_saved_export": same_as_saved,
            "v04_minus_g5_equals_v03": not differences,
            "differences": differences,
            "g5_records": g5,
            "sarif": {p: sarif_keeps_every_alert(out / p / identifier) for p in PROFILES},
            "evidence_step": (v04.get("steps", {}).get("javascript", {}).get("codeql-evidence") or {}).get("status"),
        })
    return {"sources": rows, "all_ok": all(r["v03_equals_saved_export"] and r["v04_minus_g5_equals_v03"]
                                            and all(s["ok"] for s in r["sarif"].values()) for r in rows)}


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["collect", "compare"])
    parser.add_argument("out", type=Path)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    if args.mode == "collect":
        collect(args.out)
        return 0
    result = compare(args.out)
    text = json.dumps(result, indent=1, ensure_ascii=False) + "\n"
    if args.json:
        args.json.write_bytes(text.encode())
    print(text)
    return 0 if result["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
