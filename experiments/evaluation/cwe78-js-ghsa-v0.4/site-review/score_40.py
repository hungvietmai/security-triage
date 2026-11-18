"""Score the independent site review of the 40 held-out H2 cases (answers-40.json). Not part of the protocol.

    python -I artifacts/cwe78-js-eval/ghsa/site-review/score_40.py

The protocol's result on 40 cases is score.py with labeler 1's site labels and does not change. This
separate analysis counts, with the same matching rule as score.py (a site is reported when a candidate in
the same file starts on its pre_line; only `shell_command` cases with sites; only pre-patch snapshots whose
scan completed on the pinned bytes), the sites reported and missed for each label set:

- on the 40 cases: labeler 1 (the protocol's labels) and the independent reviewer (answers-40.json);
- on the 10 cases labeled twice: labeler 1, labeler 2, the orchestrating assistant's adjudication of the
  six disputed cases (accepted by the user, 2026-11-18) and the independent reviewer.

A case the reviewer marked "chưa xác định" is in no count of the reviewer's set. It also compares the
reviewer's decision with labeler 1's, case by case. Writes score-40-cases.json and prints a summary.
"""

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
GHSA = HERE.parent


def _module(path, name):
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    review = _module(HERE / "site_review.py", "site_review")
    score = _module(GHSA / "score.py", "score")
    cases, first, second, agreement = review.records()
    every = {}
    for path in sorted((GHSA / "labels").glob("sites-1-*.json")):
        for record in json.loads(path.read_text(encoding="utf-8")):
            every[record["case"]] = record
    twice = [row["case"] for row in agreement]
    disputed = {row["case"] for row in agreement if not row["same"]}
    human = json.loads((HERE / "answers-40.json").read_text(encoding="utf-8"))
    orchestrator = {a["case"]: a for a in json.loads(
        (HERE / "adjudication-orchestrator.json").read_text(encoding="utf-8"))["answers"]}
    assert sorted(human) == sorted(cases) and all(a.get("decision") for a in human.values())

    def from_record(record):
        if record["weakness_kind"] != "shell_command" or record["case_label"] != "labeled":
            return None
        return sorted({(s["file"], int(s["pre_line"])) for s in record["sites"]}) or None

    def from_answer(answer):
        if answer["decision"] != "sites" or answer.get("weakness_kind") != "shell_command":
            return None
        return sorted({(s["file"], int(s["pre_line"])) for s in answer["sites"]}) or None

    def adjudicated(name):
        return from_answer(orchestrator[name]) if name in disputed else from_record(first[name])

    sets40 = {"labeler 1 (protocol)": lambda n: from_record(every[n]),
              "independent reviewer": lambda n: from_answer(human[n])}
    sets10 = {"labeler 1 (protocol)": lambda n: from_record(first[n]),
              "labeler 2": lambda n: from_record(second[n]),
              "adjudicated by the orchestrating assistant": adjudicated,
              "independent reviewer": lambda n: from_answer(human[n])}

    def count(names, pick):
        hit = miss = counted = cases_hit = 0
        rows, not_scored = [], []
        for name in names:
            sites = pick(name)
            if sites is None:
                continue
            folder = GHSA / "runs" / name / "pre"
            manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
            if manifest["scan_status"] != "completed" or not manifest["pinned_bytes"]:
                not_scored.append({"case": name, "scan": manifest["scan_status"]})
                continue
            units = score.units_of(json.loads((folder / "report.json").read_text(encoding="utf-8")))
            counted += 1
            found_any = False
            for site in sites:
                found = site in units
                found_any |= found
                hit += found
                miss += not found
                rows.append({"case": name, "site": list(site), "reported": found,
                             "kept_after_v0.4": bool(found and not units[site]["filtered"])})
            cases_hit += found_any
        return {"cases_counted": counted, "cases_with_a_reported_site": cases_hit,
                "sites_reported": hit, "sites_missed": miss, "not_scored": not_scored, "rows": rows}

    names40 = sorted(cases)
    compared = []
    for name in names40:
        one, two = every[name], human[name]
        mine = (one["case_label"], one["weakness_kind"], sorted({(s["file"], int(s["pre_line"])) for s in one["sites"]}))
        theirs = ("unresolved" if two["decision"] != "sites" else "labeled", two.get("weakness_kind"),
                  sorted({(s["file"], int(s["pre_line"])) for s in two.get("sites", [])}))
        compared.append({"case": name, "disputed_between_labelers": name in disputed, "twice": name in twice,
                         "same_kind": mine[1] == theirs[1] and mine[0] == theirs[0],
                         "same_sites": mine == theirs, "labeler_1": [mine[0], mine[1], mine[2]],
                         "reviewer": [theirs[0], theirs[1], theirs[2]], "reviewer_note": two.get("note", "")})
    result = {
        "forty": {title: count(names40, pick) for title, pick in sets40.items()},
        "ten_labeled_twice": {title: count(twice, pick) for title, pick in sets10.items()},
        "reviewer_vs_labeler_1": {
            "cases": len(compared),
            "same_decision_and_sites": sum(c["same_sites"] for c in compared),
            "same_kind_other_sites": sum(c["same_kind"] and not c["same_sites"] for c in compared),
            "different_kind_or_unresolved": sum(not c["same_kind"] for c in compared),
            "rows": compared,
        },
    }
    (HERE / "score-40-cases.json").write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n",
                                              encoding="utf-8")
    for scope in ("forty", "ten_labeled_twice"):
        for title, value in result[scope].items():
            print(scope, "|", title, "| cases", value["cases_counted"], "| cases hit", value["cases_with_a_reported_site"],
                  "| sites reported", value["sites_reported"], "| missed", value["sites_missed"],
                  "| not scored", len(value["not_scored"]))
    agreement_summary = {k: v for k, v in result["reviewer_vs_labeler_1"].items() if k != "rows"}
    print("reviewer vs labeler 1:", agreement_summary)


if __name__ == "__main__":
    main()
