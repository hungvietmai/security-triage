"""Figures of thesis section 3.3.5 that score.py does not produce, recomputed from stored files.

    python -I artifacts/cwe78-js-eval/ghsa/figures.py [--json OUT]

Not frozen; written after scoring (deviation D6 covers the wrong-merge re-reading). Reads only files
kept in the bundle: cases.json, sites.json, runs/*/*/{manifest,report}.json and report.sarif,
diagnostics.json, score.json and site-review/score-10-cases.json. Prints the figures as JSON.
"""

import argparse
import importlib.util
import json
import statistics
from collections import Counter
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXEC_SINKS = {"child_process.exec", "child_process.execSync"}
CONTROL, EVIDENCE = "st/cwe-78-js/shell-call", "st/cwe-78-js/constant-or-numeric"
CONSTRUCTED = "js/shell-command-constructed-from-input"


def load(name):
    return json.loads((HERE / name).read_text(encoding="utf-8"))


def scorer():
    spec = importlib.util.spec_from_file_location("score", HERE / "score.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def scans():
    """(case, role) -> (manifest, report) for every scan."""
    found = {}
    for manifest_path in sorted((HERE / "runs").glob("*/*/manifest.json")):
        folder = manifest_path.parent
        found[(folder.parent.name, folder.name)] = (
            json.loads(manifest_path.read_text(encoding="utf-8")),
            json.loads((folder / "report.json").read_text(encoding="utf-8")),
        )
    return found


def completed(found):
    return {key: value for key, value in found.items()
            if value[0]["scan_status"] == "completed" and value[0]["pinned_bytes"]}


def candidate_sinks(done):
    kinds = Counter(c.get("sink_kind") for _, report in done.values() for c in report["candidates"])
    in_scope = sum(n for kind, n in kinds.items() if kind in EXEC_SINKS)
    reasons = Counter()
    for _, report in done.values():
        for c in report["candidates"]:
            if c.get("sink_kind") in EXEC_SINKS:
                reason = c.get("reason") or ""
                reasons["not_proven" if "không chứng minh được chuỗi lệnh" in reason else "other"] += 1
    return {"candidates": sum(kinds.values()), "exec_or_execSync": in_scope,
            "other_sinks": sum(kinds.values()) - in_scope, "by_kind": dict(sorted(kinds.items())),
            "exec_or_execSync_by_g5_reason": dict(reasons)}


def diagnostics(done):
    snapshots = load("diagnostics.json")["snapshots"]
    located = examined = proven = 0
    proven_calls, trips = [], set()
    for case, role in done:
        record = snapshots[f"{case}|{role}"]
        sinks = {(s[0], s[1]) for s in record.get("shell_string_sinks", [])}
        rows = record.get("evidence") or []
        control = {(r[1], r[2]) for r in rows if r[0] == CONTROL}
        evidence = {(r[1], r[2]) for r in rows if r[0] == EVIDENCE}
        located += len(sinks)
        examined += len(sinks & control)
        proven += len(sinks & evidence)
        proven_calls += [(case, role, path, line) for path, line in sinks & evidence]
        if record.get("guard"):
            trips.add((case, role))
    with_candidate = sum(
        1 for case, role, path, line in proven_calls
        if any(c["path"] == path and c.get("start_line") == line for c in done[(case, role)][1]["candidates"]))
    return {"snapshots": len(done), "located_exec_calls": located, "examined_by_control_query": examined,
            "proven": proven, "proven_with_a_candidate": with_candidate,
            "guard_trip_snapshots": len(trips), "guard_trip_cases": len({case for case, _ in trips})}


def wrong_merges():
    """Every alert the frozen check flags, re-read by its related "shell command" location."""
    flagged = load("score.json")["wrong_merges"]["wrong"]
    inside = 0
    rules = Counter()
    for item in flagged:
        case, role, path, _ = item["unit"].split("|")
        sarif = json.loads((HERE / "runs" / case / role / "report.sarif").read_text(encoding="utf-8"))
        for run in sarif["runs"]:
            for result in run.get("results", []):
                location = result["locations"][0]["physicalLocation"]
                if not location["artifactLocation"]["uri"].endswith(path):
                    continue
                if location.get("region", {}).get("startLine") != item["alert_line"]:
                    continue
                rules[result.get("ruleId")] += 1
                sinks = [r["physicalLocation"]["region"]["startLine"] for r in result.get("relatedLocations", [])
                         if r.get("message", {}).get("text") == "shell command"]
                if sinks and all(item["call"][0] <= s <= item["call"][1] for s in sinks):
                    inside += 1
                break
            else:
                continue
            break
    return {"flagged_alerts": len(flagged), "flagged_units": len({w["unit"] for w in flagged}),
            "rules": dict(rules), "related_shell_command_inside_the_call": inside,
            "wrong_after_reading_the_sink": len(flagged) - inside}


def scan_seconds(done):
    seconds = []
    for _, report in done.values():
        start = datetime.fromisoformat(report["started_at"].replace("Z", "+00:00"))
        end = datetime.fromisoformat(report["finished_at"].replace("Z", "+00:00"))
        seconds.append((end - start).total_seconds())
    return {"scans": len(seconds), "median": round(statistics.median(seconds), 1), "max": round(max(seconds), 1)}


def known_sites(done, module):
    """Cases with at least one known site reported, per configuration, on completed pre-patch scans."""
    sites = {s["case"]: s for s in load("sites.json")["cases"]}
    labeled = {case: [(x["file"], int(x["pre_line"])) for x in record["sites"]]
               for case, record in sites.items()
               if record["weakness_kind"] == "shell_command" and record["case_label"] == "labeled"}
    per_case = {}
    for case, positions in labeled.items():
        if (case, "pre") not in done:
            continue
        units = module.units_of(done[(case, "pre")][1])
        per_case[case] = {"sites": len(positions), "units": {p: units[p] for p in positions if p in units}}
    table = {}
    for name in module.CONFIGURATIONS:
        hit = sum(1 for row in per_case.values() if any(module.member(name, u) for u in row["units"].values()))
        table[name] = {"cases_hit": hit, "cases_missed": len(per_case) - hit}
    largest = max(per_case.items(), key=lambda item: item[1]["sites"])
    return {"cases": len(per_case), "sites": sum(r["sites"] for r in per_case.values()),
            "largest_case": {"case": largest[0], "sites": largest[1]["sites"]}, "by_configuration": table}


def patched_sites(done):
    rows = load("score.json")["patched_sites"]
    kept = [r for r in rows if (r["case"], "post") in done]
    return {"sites_on_completed_fix_scans": len(kept), "reported": sum(r["reported"] for r in kept),
            "filtered": sum(r["filtered"] for r in kept),
            "reported_by_post_label": dict(Counter(r["post"] for r in kept if r["reported"]))}


def proofs_at_vulnerable_calls():
    """Whether the evidence query proved any call that is a known site or carries a Có lỗi or Chưa
    xác định label: G5 filters only proven calls, so this bounds its wrong filters on real cases.
    Uses every snapshot the diagnostic pass completed (scans completed or partial)."""
    snapshots = load("diagnostics.json")["snapshots"]

    def sets(key):
        record = snapshots.get(key) or {}
        rows = record.get("evidence") or []
        return ({(r[1], r[2]) for r in rows if r[0] == CONTROL}, {(r[1], r[2]) for r in rows if r[0] == EVIDENCE},
                record.get("status") == "done")

    sites = {"total": 0, "without_diagnostics": 0, "examined": 0, "proven": 0}
    for record in load("sites.json")["cases"]:
        if record["weakness_kind"] != "shell_command" or record["case_label"] != "labeled":
            continue
        control, proven, done = sets(f"{record['case']}|pre")
        for site in record["sites"]:
            sites["total"] += 1
            if not done:
                sites["without_diagnostics"] += 1
                continue
            position = (site["file"], int(site["pre_line"]))
            sites["examined"] += position in control
            sites["proven"] += position in proven
    labels = {}
    for row in load("candidate-labels.json")["labels"]:
        labels.setdefault(row["key"], set()).add(row["label"])
    units = {"total": 0, "without_diagnostics": 0, "examined": 0, "proven": 0}
    for key, values in labels.items():
        if not values & {"Có lỗi", "Chưa xác định"}:
            continue
        case, role, path, line = key.split("|")
        control, proven, done = sets(f"{case}|{role}")
        units["total"] += 1
        if not done:
            units["without_diagnostics"] += 1
            continue
        units["examined"] += (path, int(line)) in control
        units["proven"] += (path, int(line)) in proven
    return {"known_vulnerable_sites": sites, "units_labeled_vulnerable_or_undetermined": units}


def g5_scope_breakdown(done, module):
    """Why each candidate of a completed scan stays in the review list, as far as G5 is concerned.

    In scope means an `exec`/`execSync` candidate. Each is put in one bucket, in this order:
    not examined by the control query; insufficient data (the guard gave up for the whole
    database, or for the candidate's file, or the evidence step did not complete); proven but
    kept on a conflicting claim; examined and not proven. Each bucket is crossed with the unit's
    labels (known site = Có lỗi) and, for safe units, the labeler's class.
    """
    snapshots = load("diagnostics.json")["snapshots"]
    sites = {s["case"]: s for s in load("sites.json")["cases"]}
    labels = {}
    for row in load("candidate-labels.json")["labels"]:
        labels.setdefault(row["key"], []).append(row)
    buckets = Counter()
    by_label = {}
    safe_classes = Counter()
    safe_units = []
    for (case, role), (_, report) in sorted(done.items()):
        record = snapshots.get(f"{case}|{role}") or {}
        rows = record.get("evidence") or []
        control = {(r[1], r[2]) for r in rows if r[0] == CONTROL}
        evidence = {(r[1], r[2]) for r in rows if r[0] == EVIDENCE}
        trips = record.get("guard") or []
        database_trip = any(line.startswith("database:") for r in trips for line in (r[-1] or "").splitlines())
        file_trips = {r[1] for r in trips if any(line.startswith("file:") for line in (r[-1] or "").splitlines())}
        step = (report.get("steps", {}).get("javascript", {}).get("codeql-evidence") or {}).get("status")
        for path, line in module.units_of(report):
            unit = module.units_of(report)[(path, line)]
            if not set(unit["sink_kinds"]) & EXEC_SINKS:
                continue
            if (path, line) not in control:
                bucket = "not_examined"
            elif step != "completed":
                bucket = "insufficient_data:evidence_step_incomplete"
            elif database_trip:
                bucket = "insufficient_data:guard_gave_up_for_the_database"
            elif path in file_trips:
                bucket = "insufficient_data:guard_gave_up_for_the_file"
            elif (path, line) in evidence and unit["proof_contradicted"]:
                bucket = "proven_kept_on_conflict"
            elif (path, line) in evidence:
                bucket = "proven_kept_other"
            else:
                bucket = "examined_not_proven"
            buckets[bucket] += 1
            values = sorted({r["label"] for r in labels.get(f"{case}|{role}|{path}|{line}", [])})
            record_site = sites.get(case) or {}
            if role == "pre" and record_site.get("weakness_kind") == "shell_command" and \
                    record_site.get("case_label") == "labeled" and \
                    any(s["file"] == path and int(s["pre_line"]) == line for s in record_site["sites"]):
                values = sorted(set(values) | {"Có lỗi"})
            label = "/".join(values) if values else "chưa gán nhãn"
            by_label.setdefault(bucket, Counter())[label] += 1
            if values == ["An toàn"]:
                classes = sorted({r.get("class") or "" for r in labels.get(f"{case}|{role}|{path}|{line}", [])})
                for r in labels.get(f"{case}|{role}|{path}|{line}", []):
                    safe_classes[(bucket, r.get("class") or "")] += 1
                safe_units.append({"unit": f"{case}|{role}|{path}|{line}", "bucket": bucket, "classes": classes})
    return {"in_scope_candidates": sum(buckets.values()), "by_bucket": dict(sorted(buckets.items())),
            "by_bucket_and_label": {b: dict(sorted(c.items())) for b, c in sorted(by_label.items())},
            "safe_by_bucket_and_class": {f"{b}|{c}": n for (b, c), n in sorted(safe_classes.items())},
            "safe_units": safe_units}


def ten_cases():
    """Case-level view of the ten-case site review (site_review.py score)."""
    result = {}
    for label, block in load("site-review/score-10-cases.json").items():
        by_case = {}
        for row in block["rows"]:
            if "site" in row:
                by_case.setdefault(row["case"], []).append(row["reported"])
        result[label] = {"cases": len(by_case), "cases_hit": sum(1 for v in by_case.values() if any(v)),
                         "cases_missed": sum(1 for v in by_case.values() if not any(v)),
                         "sites_per_case": {case: len(v) for case, v in sorted(by_case.items())}}
    return result


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    module = scorer()
    found = scans()
    done = completed(found)
    figures = {
        "scan_states": dict(sorted(Counter(m["scan_status"] for m, _ in found.values()).items())),
        "candidates_on_completed_scans": candidate_sinks(done),
        "diagnostics_on_completed_scans": diagnostics(done),
        "wrong_merge_check": wrong_merges(),
        "scan_seconds": scan_seconds(done),
        "known_sites_by_case": known_sites(done, module),
        "patched_sites": patched_sites(done),
        "proofs_at_vulnerable_calls": proofs_at_vulnerable_calls(),
        "g5_scope_breakdown": g5_scope_breakdown(done, module),
        "ten_case_review_by_case": ten_cases(),
    }
    text = json.dumps(figures, indent=1, ensure_ascii=False, sort_keys=True) + "\n"
    if args.json:
        args.json.write_bytes(text.encode("utf-8"))
    print(text, end="")


if __name__ == "__main__":
    main()
