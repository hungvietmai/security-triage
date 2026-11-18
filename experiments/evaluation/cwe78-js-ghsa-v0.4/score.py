"""Score the CWE-78 JavaScript held-out set: configurations, filtering, review load and time.

    python -I artifacts/cwe78-js-eval/ghsa/score.py [--json OUT]

Reads cases.json, sites.json (known sites, labeled before the scans), runs/<case>/<role>/ (one scan
per snapshot with command-injection-v0.4), candidate-labels.json (labels of candidates, made after
the scans from code-only packets) and spans.json (call spans the sink locator reports on the pinned
archives, for the wrong-merge check). Writes nothing but OUT.

Unit: one line of one file on which a candidate starts (the candidates of one line are one review
item). A unit is filtered when every candidate on its line is; under the "current" adjudication
(v0.3, rules G1 to G4) when every candidate on its line has a filter rule other than G5.

Primary table: pre-patch snapshots whose scan completed on the pinned bytes. Partial scans are
reported apart, failed scans and scans of other bytes are listed only.

Configurations (which units a reviewer sees):
  semgrep, codeql, eslint            units with an alert of that tool
  semgrep -> codeql                  units with a Semgrep and a CodeQL alert (the outline's flow)
  (semgrep | eslint) -> codeql       units with a screening alert and a CodeQL alert
  union                              every unit (union of all sources after merging)
  after current filtering (v0.3)     units not filtered by G1 to G4
  after new evidence (v0.4)          units not filtered by any rule

Labels: a unit at a known pre-patch site (sites.json, case labeled `shell_command`) is Có lỗi; a
unit at a patched site on the fix commit takes the site's `post` label; every unit also takes its
candidate labels. Units without a label count in review load, never in precision. A unit with two
different labels is "disputed": for precision it counts as Chưa xác định. A filtered unit without
any label stops the scoring: every filtered unit must be labeled.

Integration rule (protocol section 8), over every completed snapshot on the pinned bytes and the
frozen profile, pre and post: G5 must filter at least one unit that v0.3 does not filter and whose
every label is An toàn, and no unit G5 filters may carry a label Có lỗi or Chưa xác định.
"""

import argparse
import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
NEW_RULE = "G5_JS_CONSTANT_OR_NUMERIC_COMMAND"
# Start of the kept reason the worker records when the proof holds but a tool claims a flow.
PROOF_CONTRADICTED = "CodeQL chứng minh chuỗi lệnh chỉ gồm hằng và giá trị số, nhưng một"
CONFIGURATIONS = (
    "semgrep", "codeql", "eslint", "semgrep -> codeql", "(semgrep | eslint) -> codeql", "union",
    "after current filtering (v0.3)", "after new evidence (v0.4)",
)
JS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")


def member(name, unit):
    tools = set(unit["tools"])
    return {
        "semgrep": "semgrep" in tools,
        "codeql": "codeql" in tools,
        "eslint": "eslint" in tools,
        "semgrep -> codeql": {"semgrep", "codeql"} <= tools,
        "(semgrep | eslint) -> codeql": "codeql" in tools and bool({"semgrep", "eslint"} & tools),
        "union": True,
        "after current filtering (v0.3)": not unit["filtered_v03"],
        "after new evidence (v0.4)": not unit["filtered"],
    }[name]


def units_of(report):
    """The units of one scan, keyed by (path, line), from its exported report."""
    by_line = defaultdict(list)
    for candidate in report["candidates"]:
        if not (candidate.get("path") or "").lower().endswith(JS):
            continue
        line = candidate.get("start_line")
        key = (candidate["path"], line if line is not None else f"U:{candidate['candidate_key'][:12]}")
        by_line[key].append(candidate)
    units = {}
    for key, candidates in by_line.items():
        rules = [set(c.get("filter_rules") or []) for c in candidates]
        units[key] = {
            "tools": sorted({t for c in candidates for t in c["tools"]}),
            "filtered": all(c["disposition"] == "filtered" for c in candidates),
            "filtered_v03": all(r - {NEW_RULE} for r in rules),
            "g5": any(NEW_RULE in r for r in rules),
            "rules": sorted(set().union(*rules)),
            "priority": min((c["priority"] for c in candidates), key="P1 P2 U P3 P4".split().index),
            "reasons": sorted({c.get("reason") or "" for c in candidates}),
            "candidate_keys": sorted(c["candidate_key"] for c in candidates),
            "sink_kinds": sorted({c.get("sink_kind") or "" for c in candidates}),
            "raw_alerts": sum(c.get("raw_alerts") or 0 for c in candidates),
            "proof_contradicted": any(PROOF_CONTRADICTED in (c.get("reason") or "") for c in candidates),
        }
    return units


def ratio(a, b):
    return round(a / b, 4) if b else None


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    cases = {c["case"]: c for c in json.loads((HERE / "cases.json").read_bytes())["cases"]}
    sites = {s["case"]: s for s in json.loads((HERE / "sites.json").read_bytes())["cases"]}
    labels_file = HERE / "candidate-labels.json"
    labeled = defaultdict(list)
    if labels_file.is_file():
        for row in json.loads(labels_file.read_bytes())["labels"]:
            labeled[row["key"]].append(row)
    spans = json.loads((HERE / "spans.json").read_bytes()) if (HERE / "spans.json").is_file() else {}
    frozen = json.loads((HERE / "FREEZE.json").read_bytes())
    (profile_sha256,) = frozen["profile_manifest"].values()

    scans, units = [], {}
    for case in cases:
        for role in ("pre", "post"):
            folder = HERE / "runs" / case / role
            if not (folder / "manifest.json").is_file():
                scans.append({"case": case, "role": role, "state": "not_scanned"})
                continue
            manifest = json.loads((folder / "manifest.json").read_bytes())
            report = json.loads((folder / "report.json").read_bytes())
            state = manifest["scan_status"]
            if not manifest["pinned_bytes"]:
                state = "other_bytes"
            elif report.get("profile_sha256") != profile_sha256:
                state = "other_profile"
            steps = report.get("steps", {}).get("javascript", {})
            scans.append({"case": case, "role": role, "state": state, "steps": steps,
                          "stages": report.get("stages")})
            if state in ("completed", "partial"):
                for (path, line), unit in units_of(report).items():
                    units[(case, role, path, line)] = {**unit, "state": state}

    # Labels of units.
    def label_of(key):
        case, role, path, line = key
        record = sites.get(case, {})
        values = [r["label"] for r in labeled.get(f"{case}|{role}|{path}|{line}", [])]
        if record.get("weakness_kind") == "shell_command" and record.get("case_label") == "labeled":
            for site in record["sites"]:
                if role == "pre" and site["file"] == path and site["pre_line"] == line:
                    values.append("Có lỗi")
                if role == "post" and site["file"] == path and site.get("post_line") == line and \
                        site.get("post") in ("An toàn", "Chưa xác định"):
                    values.append(site["post"])
        distinct = sorted(set(values))
        if not distinct:
            return None, []
        return (distinct[0] if len(distinct) == 1 else "disputed"), distinct

    for key, unit in units.items():
        unit["label"], unit["labels"] = label_of(key)
    unlabeled_filtered = sorted("|".join(map(str, k)) for k, u in units.items() if u["filtered"] and not u["labels"])
    if unlabeled_filtered and labels_file.is_file():
        raise SystemExit(f"filtered units without a label: {unlabeled_filtered[:5]}")

    def table(state, role="pre"):
        chosen = {k: u for k, u in units.items() if u["state"] == state and k[1] == role}
        known = [(c, s) for c, r in sites.items() if r.get("weakness_kind") == "shell_command"
                 and r.get("case_label") == "labeled"
                 for s in r["sites"]
                 if any(x["case"] == c and x["role"] == role and x["state"] == state for x in scans)]
        line_of = (lambda s: s["pre_line"]) if role == "pre" else (lambda s: s.get("post_line"))
        rows = {}
        for name in CONFIGURATIONS:
            inside = {k: u for k, u in chosen.items() if member(name, u)}
            detected = sum(1 for c, s in known if (c, role, s["file"], line_of(s)) in inside)
            tp = sum(1 for u in inside.values() if u["label"] == "Có lỗi")
            fp = sum(1 for u in inside.values() if u["label"] == "An toàn")
            precision, recall = ratio(tp, tp + fp), ratio(detected, len(known))
            rows[name] = {
                "review_items": len(inside), "known_sites_detected": detected,
                "known_sites_missed": len(known) - detected,
                "labeled_vulnerable": tp, "labeled_safe": fp,
                "labeled_undetermined_or_disputed": sum(1 for u in inside.values() if u["label"] in ("Chưa xác định", "disputed")),
                "unlabeled": sum(1 for u in inside.values() if u["label"] is None),
                "precision_labeled": precision, "recall_known_sites": recall,
                "f1": round(2 * precision * recall / (precision + recall), 4) if precision and recall else None,
            }
        def filtered(predicate):
            hit = [u for u in chosen.values() if predicate(u)]
            return {"units": len(hit), "by_label": dict(Counter(str(u["label"]) for u in hit)),
                    "wrongly_filtered_any_labeler": sum(1 for u in hit if {"Có lỗi", "Chưa xác định"} & set(u["labels"]))}
        return {
            "snapshots": sum(1 for x in scans if x["role"] == role and x["state"] == state),
            "known_sites": len(known), "units": len(chosen), "configurations": rows,
            "filtered_v03": filtered(lambda u: u["filtered_v03"]),
            "filtered_v04": filtered(lambda u: u["filtered"]),
            "filtered_only_by_new_rule": filtered(lambda u: u["filtered"] and not u["filtered_v03"]),
            "new_rule_recorded": filtered(lambda u: u["g5"]),
            "proven_kept_on_flow_claim": filtered(lambda u: u["proof_contradicted"]),
        }

    # Patched sites on the fix commit.
    patched = []
    for case, record in sites.items():
        if record.get("weakness_kind") != "shell_command" or record.get("case_label") != "labeled":
            continue
        for site in record["sites"]:
            if site.get("post_line"):
                unit = units.get((case, "post", site["file"], site["post_line"]))
                patched.append({"case": case, "file": site["file"], "post": site.get("post"),
                                "reported": unit is not None, "filtered": bool(unit and unit["filtered"]),
                                "rules": unit["rules"] if unit else []})

    # Wrong merges: an alert of a call candidate whose region is not inside the call's span.
    wrong = []
    for (case, role, path, line), unit in units.items():
        call = spans.get(f"{case}|{role}|{path}|{line}")
        if not call:
            continue
        sarif = json.loads((HERE / "runs" / case / role / "report.sarif").read_bytes())
        for run in sarif["runs"]:
            for result in run.get("results", []):
                props = result.get("properties", {}).get("securityTriage", {})
                if props.get("candidateKey") not in unit["candidate_keys"]:
                    continue
                region = result["locations"][0]["physicalLocation"].get("region", {})
                start = region.get("startLine")
                if start is not None and not (call[0] <= start <= call[1]):
                    wrong.append({"unit": f"{case}|{role}|{path}|{line}", "alert_line": start, "call": call})

    seconds = defaultdict(list)
    for x in scans:
        if x.get("state") == "completed":
            for name, step in (x.get("steps") or {}).items():
                if isinstance(step.get("seconds"), (int, float)):
                    seconds[name].append(step["seconds"])
    new_only = {k: u for k, u in units.items() if u["state"] == "completed" and u["filtered"] and not u["filtered_v03"]}
    by_new_rule = {k: u for k, u in units.items() if u["state"] == "completed" and u["g5"]}
    benefit = sorted("|".join(map(str, k)) for k, u in new_only.items() if u["labels"] and set(u["labels"]) == {"An toàn"})
    harm = sorted("|".join(map(str, k)) for k, u in by_new_rule.items()
                  if {"Có lỗi", "Chưa xác định"} & set(u["labels"]))
    integration = {
        "units_filtered_only_by_new_rule": len(new_only),
        "of_which_safe_by_every_label": benefit,
        "units_the_new_rule_filtered_with_a_vulnerable_or_undetermined_label": harm,
        "criterion_1_benefit": bool(benefit),
        "criterion_2_no_wrong_filter": not harm,
        "integrate": bool(benefit) and not harm,
    }
    result = {
        "integration_rule": integration,
        "scans": dict(Counter(f"{x['role']}:{x['state']}" for x in scans)),
        "primary_pre_completed": table("completed", "pre"),
        "pre_partial": table("partial", "pre"),
        "post_completed": table("completed", "post"),
        "patched_sites": patched,
        "wrong_merges": {"checked_units": sum(1 for k in units if f"{k[0]}|{k[1]}|{k[2]}|{k[3]}" in spans),
                         "wrong": wrong},
        "step_seconds": {name: {"runs": len(v), "median": round(statistics.median(v), 2), "max": round(max(v), 2)}
                         for name, v in sorted(seconds.items())},
    }
    text = json.dumps(result, indent=1, ensure_ascii=False) + "\n"
    if args.json:
        args.json.write_bytes(text.encode())
    print(text)


if __name__ == "__main__":
    main()
