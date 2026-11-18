"""Score the development run of the JavaScript evidence pack js-0.1 on the 84 npm sources.

    python experiments/evaluation/js-evidence-v0.4/dev_score.py <dev-run.json> [--json OUT]

Joins the run of dev_run.py with the saved v0.3 exports and the labels of js-labels-v0.3 (146
units). A unit is one line of one file on which a candidate starts. Rule G5 would filter a unit
when its candidate's call is `child_process.exec` or `execSync`, the evidence query proved that
exact call, and every alert of the unit comes from a rule the claims mapping
(profiles/command-injection-v0.2/rule-claims-v3.json) classes as `audit`, read from the saved
SARIF: a CodeQL alert or a `flow` rule blocks it (proof contradicted), an unmapped rule too (claim
unresolved). The saved exports are read, never changed. This is development data: the pack was
written while looking at it.
"""

import argparse
import importlib.util
import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
LABELS = HERE.parent / "js-labels-v0.3"
MATCHING = HERE.parent / "js-matching-v0.3"
SHELL_STRING = {"child_process.exec", "child_process.execSync"}
CLAIMS = HERE.parents[2] / "profiles" / "command-injection-v0.2" / "rule-claims-v3.json"


def claim_families():
    """(tool, rule ID) -> claim family, as the worker's assessment reads the mapping."""
    rules = json.loads(CLAIMS.read_bytes())["rules"]
    return {(rule["tool"], rule["rule_id"]): rule["claim_family"] for rule in rules}


def alert_claims(source_id):
    """candidate key -> claim families of its alerts, from the saved SARIF."""
    families = claim_families()
    sarif = json.loads((MATCHING / "inputs" / source_id / "report.sarif").read_bytes())
    found = {}
    for run in sarif["runs"]:
        tool = run["tool"]["driver"]["name"].lower()
        for result in run.get("results", []):
            key = result.get("properties", {}).get("securityTriage", {}).get("candidateKey")
            rule = result.get("ruleId") or ""
            family = "flow" if tool == "codeql" else families.get((tool, rule), "classification_unresolved")
            found.setdefault(key, set()).add(family)
    return found


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def candidate_kinds():
    """(source id, path, start line) -> (sink kinds, claim families of the alerts) on that line."""
    kinds = {}
    for folder in sorted((MATCHING / "inputs").iterdir()):
        report = json.loads((folder / "report.json").read_bytes())
        claims = alert_claims(folder.name)
        for candidate in report["candidates"]:
            if candidate.get("start_line") is None:
                continue
            key = (folder.name, candidate["path"], candidate["start_line"])
            entry = kinds.setdefault(key, (set(), set()))
            entry[0].add(candidate.get("sink_kind"))
            entry[1].update(claims.get(candidate["candidate_key"], {"classification_unresolved"}))
    return kinds


def evaluate(run):
    units, _ = _load("score_labels", LABELS / "score_labels.py").build_units()["all"]
    kinds = candidate_kinds()
    by_source = {source["id"]: source for source in run["sources"]}
    spans = Counter()
    for source in run["sources"]:
        if source["status"] != "done":
            spans["source_not_done"] += 1
            continue
        sinks = {tuple(item[:5]) for item in source["shell_string_sinks"]}
        control = {tuple(item) for item in source["locations"]["control"]}
        evidence = {tuple(item) for item in source["locations"]["evidence"]}
        spans["shell_string_sinks"] += len(sinks)
        spans["control_locations"] += len(control)
        spans["sinks_matched_by_control"] += len(sinks & control)
        spans["sinks_without_control"] += len(sinks - control)
        spans["control_without_sink"] += len(control - sinks)
        spans["evidence_locations"] += len(evidence)
        spans["evidence_outside_control"] += len(evidence - control)
    rows = []
    for unit in units:
        source_id, path, line = unit["id"].split("|")
        source = by_source.get(source_id, {})
        proven = False
        if isinstance(line, str) and line.isdigit() and source.get("status") == "done":
            proven = any(
                item[0] == path and item[1] == int(line) for item in source["locations"]["evidence"]
            )
        sink_kinds, families = kinds.get((source_id, path, int(line)) if line.isdigit() else None, (set(), set()))
        shell = bool(sink_kinds) and sink_kinds <= SHELL_STRING
        claimed = "flow" in families
        unresolved = bool(families - {"flow", "audit"})
        rows.append({
            "id": unit["id"],
            "label": unit["label"],
            "class": unit.get("class"),
            "tools": unit["tools"],
            "priority": unit["priority"],
            "filtered_v0_3": unit["filtered"],
            "shell_string_call": shell,
            "proven": proven and shell,
            "claim_families": sorted(families),
            "g5_would_filter": proven and shell and not claimed and not unresolved and not unit["filtered"],
            "proven_kept_on_flow_claim": proven and shell and claimed,
            "proven_kept_on_unresolved_claim": proven and shell and not claimed and unresolved,
        })
    labels = ("vulnerable", "safe", "undetermined")
    count = lambda key: {label: sum(1 for r in rows if r[key] and r["label"] == label) for label in labels}  # noqa: E731
    safe_left_v03 = sum(1 for r in rows if r["label"] == "safe" and not r["filtered_v0_3"])
    newly = count("g5_would_filter")
    seconds = [s["steps"]["codeql-construction-evidence"].get("seconds") for s in run["sources"]
               if s["status"] == "done" and "codeql-construction-evidence" in s["steps"]]
    seconds = sorted(x for x in seconds if x is not None)
    return {
        "pack_query_sha256": run["pack_query_sha256"],
        "sources": {"total": len(run["sources"]), "done": sum(1 for s in run["sources"] if s["status"] == "done"),
                    "evidence_step": Counter(s["steps"].get("codeql-construction-evidence", {}).get("status", "not_run")
                                             for s in run["sources"] if s["status"] == "done")},
        "spans": dict(spans),
        "units": len(rows),
        "proven": count("proven"),
        "g5_would_filter": newly,
        "proven_kept_on_flow_claim": count("proven_kept_on_flow_claim"),
        "proven_kept_on_unresolved_claim": count("proven_kept_on_unresolved_claim"),
        "guard": {
            "sources_with_a_database_trip": sorted(s["id"] for s in run["sources"] if any(
                (t[2] or "").startswith("database:") for t in s.get("guard_trips", []))),
            "trips_by_reason": dict(Counter((t[2] or "").split(" ")[0] + " " + " ".join((t[2] or "").split(" ")[1:3])
                                            for s in run["sources"] for t in s.get("guard_trips", []))),
        },
        "safe_left_in_review_list": {"v0.3": safe_left_v03, "v0.4": safe_left_v03 - newly["safe"]},
        "review_list_units": {
            "v0.3": sum(1 for r in rows if not r["filtered_v0_3"]),
            "v0.4": sum(1 for r in rows if not r["filtered_v0_3"]) - sum(newly.values()),
        },
        "evidence_step_seconds": {"runs": len(seconds), "median": seconds[len(seconds) // 2] if seconds else None,
                                  "max": seconds[-1] if seconds else None},
        "proven_units": [r for r in rows if r["proven"]],
        "known_sites": known_site_check(run),
        "proven_without_alert": proven_without_alert(run, rows),
    }


def known_site_check(run):
    """Every known vulnerable site of the 84 sources, with or without a candidate: proven or not."""
    known = _load("js_matching_compare", MATCHING / "compare.py").known_sites()
    sources = {s["id"]: s for s in json.loads((MATCHING / "sources.json").read_bytes())["sources"]}
    proven, total = [], 0
    for source in run["sources"]:
        meta = sources[source["id"]]
        sites = known.get(f"{meta['package']}@{meta['version']}", [])
        total += len(sites)
        if source["status"] != "done":
            continue
        evidence = {(item[0], item[1]) for item in source["locations"]["evidence"]}
        proven += [f"{source['id']}|{path}|{line}" for path, line in sites if (path, line) in evidence]
    return {"known_sites": total, "proven": proven}


def proven_without_alert(run, rows):
    """Proven calls on which no candidate starts: what the proof covers beyond the review list."""
    on_units = {r["id"] for r in rows}
    found = []
    for source in run["sources"]:
        if source["status"] != "done":
            continue
        for item in source["locations"]["evidence"]:
            key = f"{source['id']}|{item[0]}|{item[1]}"
            if key not in on_units:
                found.append(key)
    return {"count": len(found), "sample": sorted(found)[:: max(1, len(found) // 12)][:12]}


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("run", type=Path)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    result = evaluate(json.loads(args.run.read_bytes()))
    text = json.dumps(result, indent=1, ensure_ascii=False, default=dict) + "\n"
    if args.json:
        args.json.write_bytes(text.encode())
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
