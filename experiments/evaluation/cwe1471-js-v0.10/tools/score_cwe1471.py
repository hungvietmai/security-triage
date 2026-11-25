"""Score the CWE-1471 pilot: configurations C, S, C+S, V, Q, P and the one-sided controls, per snapshot.

    PYTHONPATH=backend python -X utf8 artifacts/cwe1471-eval/tools/score_cwe1471.py CASE OUT_JSON

CASE is a key of CASES; its folders hold baseline/<snap> (C and S), packout/pack-<snap>.sarif (Q),
v09/<snap> (V) and v010/<snap> (P). Written before the held-out case was opened; never changed after.
"""

import json
import sys
from pathlib import Path

from app.triage.parser_differential import crosscheck, parse_pair

BASE = Path("artifacts/cwe1471-eval")
PAIR_RULE = "st/cwe-1471-js/interpretation-pair"
FAMILY = "parser-differential"
# Where the advisory's gate and reader are, which media type and which probe classes it names, and
# which media type it says is not affected. Fixed from the maintainer's advisory and fix.
CASES = {
    "hono": {
        "folder": BASE,
        "gate_file": "src/validator/validator.ts",
        "gate_lines": (105, 110),
        "files": ("src/validator/validator.ts", "src/utils/body.ts"),
        "media": "multipart/form-data",
        "classes": ("A1", "A2"),
        "unaffected_media": ("application/x-www-form-urlencoded",),
    },
    "fastify": {
        "folder": BASE / "heldout",
        "gate_file": "lib/validation.js",
        "gate_lines": (1, 100000),
        "files": ("lib/validation.js", "lib/content-type.js"),
        "media": None,
        # "leading space": no class of the probe set (PROTOCOL-CWE1471.md, section 5).
        "classes": (),
        "unaffected_media": (),
    },
}


def sarif_alerts(path, prefix=""):
    if not path.exists():
        return None
    runs = json.loads(path.read_text(encoding="utf-8"))["runs"]
    out = set()
    for run in runs:
        for r in run.get("results", []):
            loc = r["locations"][0]["physicalLocation"]
            out.add((r["ruleId"], prefix + loc["artifactLocation"]["uri"], loc["region"]["startLine"]))
    return out


def semgrep_alerts(path):
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return {(r["check_id"].split(".")[-1], r["path"].removeprefix("/src/"), r["start"]["line"]) for r in data["results"]}


def status_of(path):
    if not path.exists():
        return {}
    return dict(line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines() if "=" in line)


def in_gate(case, file, line):
    return file == case["gate_file"] and case["gate_lines"][0] <= line <= case["gate_lines"][1]


def classify_witnesses(case, checked):
    """(advisory-class witnesses for the advisory media, witnesses for unaffected media, others)."""
    own, unaffected, other = [], [], []
    for w in checked.get("witnesses", []):
        in_class = w["class"] in case["classes"]
        if in_class and (case["media"] is None or w["media"] == case["media"]):
            own.append(w)
        elif in_class and w["media"] in case["unaffected_media"]:
            unaffected.append(w)
        else:
            other.append(w)
    return own, unaffected, other


def score_snapshot(case, snap):
    folder = case["folder"]
    row = {"snapshot": snap}
    status = status_of(folder / "baseline" / snap / "status.txt")
    c = set()
    for suite in ("security-extended", "security-and-quality"):
        found = sarif_alerts(folder / "baseline" / snap / f"codeql-{suite}.sarif")
        if found is not None:
            c |= found
    s = semgrep_alerts(folder / "baseline" / snap / "semgrep.json") or set()
    related = lambda alerts: sorted(a for a in alerts if a[1] in case["files"])  # noqa: E731
    row["C"] = {"items": len(c), "related": related(c), "hit": False,
                "status": "completed" if status.get("analyze_security-and-quality_exit") == "0" else "not completed",
                "seconds": {k: v for k, v in status.items() if k.endswith("seconds") and "semgrep" not in k}}
    row["S"] = {"items": len(s), "related": related(s), "hit": False,
                "status": "completed" if status.get("semgrep_exit") in ("0", "1") else "not completed",
                "seconds": status.get("semgrep_seconds")}
    union = {("codeql",) + a for a in c} | {("semgrep",) + a for a in s}
    row["C+S"] = {"items": len(union), "hit": False}
    # Q: the project's query alone.
    pairs = []
    q_path = folder / "packout" / f"pack-{snap}.sarif"
    if q_path.exists():
        for r in json.loads(q_path.read_text(encoding="utf-8"))["runs"][0]["results"]:
            if r["ruleId"] != PAIR_RULE:
                continue
            loc = r["locations"][0]["physicalLocation"]
            pairs.append((loc["artifactLocation"]["uri"], loc["region"]["startLine"], r["message"]["text"]))
    row["Q"] = {"items": len(pairs), "gates": [f"{f}:{l}" for f, l, _ in pairs],
                "location_hit": any(in_gate(case, f, l) for f, l, _ in pairs), "mechanism_hit": False}
    # One-sided controls on Q's output: the cross-check always "consistent" or always "inconsistent".
    row["controls"] = {"always_consistent": {"items": 0, "hit": False},
                       "always_inconsistent": {"items": len(pairs), "hit": False}}
    # The cross-check on Q's output (what P computes), for the record.
    offline = []
    for f, l, text in pairs:
        checked = crosscheck(parse_pair(text))
        own, unaffected, other = classify_witnesses(case, checked)
        offline.append({"gate": f"{f}:{l}", "outcome": checked["outcome"], "classes": checked["classes"],
                        "advisory_class_witnesses": len(own), "unaffected_media_witnesses": len(unaffected),
                        "other_witnesses": len(other)})
    row["crosscheck_on_Q"] = offline
    # V and P through the API.
    for name, sub in (("V", "v09"), ("P", "v010")):
        d = folder / sub / snap
        if not (d / "scan.json").exists():
            row[name] = None
            continue
        scan = json.loads((d / "scan.json").read_text(encoding="utf-8"))
        units = json.loads((d / "units.json").read_text(encoding="utf-8")) if (d / "units.json").exists() else []
        runs = json.loads((d / "runs.json").read_text(encoding="utf-8"))
        review = [u for u in units if u.get("disposition") == "review"]
        entry = {"status": scan["status"], "wall_seconds": scan.get("wall_seconds"), "items": len(review),
                 "units": len(units), "runs": {r["tool"]: [r["status"], r["seconds"]] for r in runs if r["language"] == "javascript"}}
        mine = [u for u in units if u.get("analysis_family") == FAMILY]
        if name == "P":
            gates = []
            hit = fp = False
            for u in mine:
                examined = ((u.get("adjudication") or {}).get("examined") or {})
                checked = examined.get("crosscheck") or {}
                own, unaffected, other = classify_witnesses(case, checked)
                at_gate = in_gate(case, u["path"], u["start_line"])
                kept = u["disposition"] == "review"
                gates.append({"gate": f"{u['path']}:{u['start_line']}", "disposition": u["disposition"],
                              "kept_because": u.get("kept_because"), "classes": checked.get("classes"),
                              "advisory_class_witnesses": len(own), "unaffected_media_witnesses": len(unaffected),
                              "other_witnesses": len(other), "at_advisory_gate": at_gate})
                if kept and at_gate and own:
                    hit = True
                if unaffected:
                    fp = True
            entry.update({"family_units": len(mine), "family_review": sum(u["disposition"] == "review" for u in mine),
                          "family_filtered": sum(u["disposition"] == "filtered" for u in mine), "gates": gates,
                          "advisory_hit": hit, "advisory_class_on_unaffected_media": fp})
        else:
            entry["covered"] = False
        row[name] = entry
    return row


def main(case_name, out):
    case = CASES[case_name]
    rows = [score_snapshot(case, snap) for snap in ("pre", "post")]
    pre, post = rows
    summary = {
        "Q_separates": pre["Q"]["location_hit"] and not post["Q"]["location_hit"],
        "P_hit_pre": bool(pre["P"] and pre["P"]["advisory_hit"]),
        "P_false_positive_post": bool(post["P"] and post["P"]["advisory_hit"]),
        "P_separates": bool(pre["P"] and pre["P"]["advisory_hit"]) and not bool(post["P"] and post["P"]["advisory_hit"]),
    }
    Path(out).write_text(json.dumps({"case": case_name, "rows": rows, "summary": summary}, indent=1, ensure_ascii=False) + "\n",
                         encoding="utf-8")
    print(json.dumps(summary))
    for row in rows:
        p = row["P"] or {}
        print(row["snapshot"], "C", row["C"]["items"], row["C"]["status"], "| S", row["S"]["items"], row["S"]["status"],
              "| C+S", row["C+S"]["items"], "| V", (row["V"] or {}).get("items"), (row["V"] or {}).get("status"),
              "| Q", row["Q"]["items"], row["Q"]["location_hit"],
              "| P", p.get("items"), p.get("status"), "family", p.get("family_review"), "/", p.get("family_units"),
              "hit", p.get("advisory_hit"))


if __name__ == "__main__":
    main(*sys.argv[1:])
