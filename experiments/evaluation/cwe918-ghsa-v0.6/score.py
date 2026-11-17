"""Score the CWE-918 GHSA measurement by the rules of PROTOCOL-GHSA-SSRF.md, per language.

    python -I artifacts/cwe918-eval/ghsa/score.py [--base=DIR] [--out=PREFIX]

Reads, under DIR (default: this folder): cases.json, labels.json, jobs.json, runs/NAME/result.json
and the snapshot archives (archives/ or the paths cases.json names). Writes PREFIX.json and
PREFIX.txt (default score). Rules (protocol, sections 5 and 6):

- Pinned rules: py/full-ssrf and py/partial-ssrf for Python, js/request-forgery for JS/TS. Only
  alerts of the case language's pinned rules count for detection.
- A run of a language is `completed`, `partial` or `failed`; a snapshot can also have a preparation
  or infrastructure error. A pair is complete when the case language's runs on both commits are
  `completed`; pairs with a `partial` run (and none `failed`) are a stratum of their own; anything
  else is "not measured", never "missed".
- Detection: a labeled location (pre: "Có lỗi") is detected when an alert of the pinned rules on
  the pre-patch commit has the same file and starts on a line of the location's span
  [start, end]. A case is detected when one of its locations is.
- Post-patch location: the lines that hold the span on the fix commit, by a line diff of the two
  versions of the file (difflib, no autojunk): an equal line maps to its new line, a replaced line
  to the lines that replaced it, a deleted line to none. The patched location is still reported
  when an alert of the pinned rules on the fix commit has the same file and starts on a mapped line.
  A file missing on one side cannot be mapped.
- Review items: one unit per distinct (file, region) of CWE-918 alerts of one run, as
  `detection.keep_detected` makes them. Units at a labeled location are counted apart; every other
  unit is "chưa phân loại" (not labeled). Units of the other language of the snapshot are
  reported apart.
- Secondary, mechanical: an alert starting inside the patch region (hunks widened by 3 lines).
"""

import difflib
import io
import json
import statistics
import sys
import tarfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES = {"python": {"py/full-ssrf", "py/partial-ssrf"}, "javascript": {"js/request-forgery"}}
NAMES = {"python": "Python", "javascript": "JavaScript/TypeScript"}


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


class Snapshot:
    def __init__(self, path):
        self.bundle = tarfile.open(fileobj=io.BytesIO(Path(path).read_bytes()), mode="r:gz")
        self.members = {m.name: m for m in self.bundle.getmembers() if m.isfile()}

    def lines(self, file):
        member = self.members.get("src/" + file)
        if member is None:
            return None
        return self.bundle.extractfile(member).read().decode("utf-8", errors="replace").splitlines()


def map_span(before, after, start, end):
    matcher = difflib.SequenceMatcher(a=before, b=after, autojunk=False)
    mapped, tags = set(), set()
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        for line in range(start, end + 1):
            if i1 <= line - 1 < i2:
                tags.add(tag)
                if tag == "equal":
                    mapped.add(j1 + (line - 1 - i1) + 1)
                elif tag == "replace":
                    mapped.update(range(j1 + 1, j2 + 1))
    how = ("equal" if tags == {"equal"} else "deleted" if not mapped else "changed")
    return sorted(mapped), how


def alerts(run, language):
    out = []
    for f in run.get("findings", []):
        region = f["reported_region"]
        out.append({"file": f["reported_path"], "start": region["startLine"],
                    "region": json.dumps(region, sort_keys=True), "rule": f["rule_id"],
                    "pinned": f["rule_id"] in RULES[language]})
    return out


def status_of(result, language):
    if result is None:
        return "not_run"
    if "preparation_error" in result:
        return "preparation_error"
    if "infrastructure_error" in result:
        return "infrastructure_error"
    run = result["languages"].get(language)
    return run["status"] if run else "not_run"


def main(args):
    options = dict(arg[2:].split("=", 1) for arg in args if arg.startswith("--"))
    base = Path(options.get("base", HERE))
    prefix = options.get("out", "score")
    cases = load(base / "cases.json")
    labels = {entry["case"]: entry for entry in load(base / "labels.json")}
    runs = base / "runs"
    rows = []
    for case in cases:
        language = case["language"]
        label = labels[case["case"]]
        names = case.get("jobs") or {side: f"{case['repository'].replace('/', '__')}@{case[side + '_commit']}"
                                     for side in ("pre", "post")}
        archive_of = {side: base / (case["archives"][side] if "archives" in case else f"archives/{names[side]}.tgz")
                      for side in ("pre", "post")}
        results = {side: (load(runs / names[side] / "result.json") if (runs / names[side] / "result.json").exists()
                          else None) for side in ("pre", "post")}
        status = {side: status_of(results[side], language) for side in ("pre", "post")}
        found = {side: (alerts(results[side]["languages"][language], language)
                        if status[side] in ("completed", "partial", "failed") else []) for side in ("pre", "post")}
        other = {side: {lang: {"status": run["status"],
                               "units": len({(a["file"], a["region"]) for a in alerts(run, lang)})}
                        for lang, run in (results[side] or {}).get("languages", {}).items() if lang != language}
                 for side in ("pre", "post")}
        seconds = {side: {lang: {"total": run["seconds"],
                                 **{p["step"]: p["seconds"] for p in run.get("processes", [])}}
                          for lang, run in (results[side] or {}).get("languages", {}).items()}
                   for side in ("pre", "post")}
        if status["pre"] == "completed" and status["post"] == "completed":
            stratum = "complete"
        elif status["pre"] in ("completed", "partial") and status["post"] in ("completed", "partial"):
            stratum = "partial"
        else:
            stratum = "not_measured"
        row = {"case": case["case"], "ghsa_id": case.get("ghsa_id"), "repository": case.get("repository"),
               "language": language, "case_label": label["case_label"],
               "weakness_kind": label.get("weakness_kind"), "status": status, "stratum": stratum,
               "seconds": seconds, "other_language": other, "locations": []}
        snapshots = {}
        labeled_units = {"pre": set(), "post": set()}
        for location in label.get("locations", []):
            path, start, end = location["file"], location["start"], location["end"]
            pinned_pre = [a for a in found["pre"] if a["pinned"] and a["file"] == path and start <= a["start"] <= end]
            labeled_units["pre"].update((a["file"], a["region"]) for a in pinned_pre)
            for side in ("pre", "post"):
                if side not in snapshots and archive_of[side].exists():
                    snapshots[side] = Snapshot(archive_of[side])
            before = snapshots["pre"].lines(path) if "pre" in snapshots else None
            after = snapshots["post"].lines(path) if "post" in snapshots else None
            if before is None or after is None:
                mapped, how = None, "file_missing"
            else:
                mapped, how = map_span(before, after, start, end)
            pinned_post = ([] if mapped is None else
                           [a for a in found["post"] if a["pinned"] and a["file"] == path and a["start"] in mapped])
            labeled_units["post"].update((a["file"], a["region"]) for a in pinned_post)
            row["locations"].append({
                "file": path, "start": start, "end": end, "pre": location["pre"], "post": location.get("post"),
                "certainty": location.get("certainty"), "detected": bool(pinned_pre),
                "rules": sorted({a["rule"] for a in pinned_pre}), "post_lines": mapped, "mapping": how,
                "post_reported": None if mapped is None else bool(pinned_post),
                "pre_alerts_in_file": sorted((a["start"], a["rule"]) for a in found["pre"] if a["file"] == path),
            })
        counted = [loc for loc in row["locations"] if loc["pre"] == "Có lỗi"]
        row["detected"] = any(loc["detected"] for loc in counted)
        row["post_reported"] = any(loc["post_reported"] for loc in counted)
        row["post_mappable"] = all(loc["post_reported"] is not None for loc in counted) and bool(counted)
        regions = {r["file"]: r for r in case.get("patch_regions", [])}
        row["patch_region_hit"] = {
            side: any(a["pinned"] and a["file"] in regions
                      and any(lo <= a["start"] <= hi for lo, hi in regions[a["file"]][side]) for a in found[side])
            for side in ("pre", "post")}
        row["units"] = {side: len({(a["file"], a["region"]) for a in found[side]}) for side in ("pre", "post")}
        row["units_at_labels"] = {side: len(labeled_units[side]) for side in ("pre", "post")}
        row["units_unclassified"] = {side: row["units"][side] - row["units_at_labels"][side] for side in ("pre", "post")}
        row["alerts"] = {side: len(found[side]) for side in ("pre", "post")}
        row["unpinned_alerts"] = sum(not a["pinned"] for side in found for a in found[side])
        rows.append(row)

    report, lines = {}, []
    for language in ("python", "javascript"):
        mine = [r for r in rows if r["language"] == language]
        labeled = [r for r in mine if r["case_label"] == "labeled"]
        sinks = [r for r in labeled if r["weakness_kind"] == "request_sink"]
        complete = [r for r in sinks if r["stratum"] == "complete"]
        partial = [r for r in sinks if r["stratum"] == "partial"]
        detected = [r for r in complete if r["detected"]]
        post_measured = [r for r in detected if r["post_mappable"]]
        all_complete = [r for r in mine if r["stratum"] == "complete"]
        times = [r["seconds"][side][language]["total"] for r in mine for side in ("pre", "post")
                 if language in r["seconds"][side]]
        times_all = [sum(v["total"] for v in r["seconds"][side].values()) for r in mine for side in ("pre", "post")
                     if r["seconds"][side]]
        report[language] = {
            "cases": len(mine),
            "case_label": dict(Counter(r["case_label"] for r in mine)),
            "weakness_kind_of_labeled": dict(Counter(r["weakness_kind"] for r in labeled)),
            "eligible_request_sink_cases": len(sinks),
            "strata_of_eligible": dict(Counter(r["stratum"] for r in sinks)),
            "status_pre": dict(Counter(r["status"]["pre"] for r in mine)),
            "status_post": dict(Counter(r["status"]["post"] for r in mine)),
            "complete_pairs_all_cases": len(all_complete),
            "complete_pairs_eligible": len(complete),
            "detected": len(detected), "missed": len(complete) - len(detected),
            "detected_by_certainty": dict(Counter(
                "cao" if any(loc["certainty"] == "cao" and loc["detected"] for loc in r["locations"]) else "trung bình"
                for r in detected)),
            "certainty_of_complete": dict(Counter(
                "cao" if any(loc["certainty"] == "cao" for loc in r["locations"] if loc["pre"] == "Có lỗi")
                else "trung bình" for r in complete)),
            "partial_detected": sum(r["detected"] for r in partial), "partial_cases": len(partial),
            "patched_location_still_reported": sum(r["post_reported"] for r in post_measured),
            "patched_location_measured": len(post_measured),
            "patched_location_still_reported_all_complete": sum(r["post_reported"] for r in complete if r["post_mappable"]),
            "patched_location_measured_all_complete": sum(r["post_mappable"] for r in complete),
            "mapping_of_detected": dict(Counter(loc["mapping"] for r in detected for loc in r["locations"]
                                                if loc["pre"] == "Có lỗi")),
            "patch_region_hit_pre": sum(r["patch_region_hit"]["pre"] for r in complete),
            "review_units_pre": sum(r["units"]["pre"] for r in all_complete),
            "review_units_post": sum(r["units"]["post"] for r in all_complete),
            "review_units_pre_at_labels": sum(r["units_at_labels"]["pre"] for r in all_complete),
            "review_units_unclassified_pre": sum(r["units_unclassified"]["pre"] for r in all_complete),
            "review_units_unclassified_post": sum(r["units_unclassified"]["post"] for r in all_complete),
            "review_units_pre_per_case_median": (statistics.median(r["units"]["pre"] for r in all_complete)
                                                 if all_complete else None),
            "commits_with_zero_units_pre": sum(r["units"]["pre"] == 0 for r in all_complete),
            "other_language_units_pre": sum(v["units"] for r in all_complete for v in r["other_language"]["pre"].values()),
            "unpinned_alerts": sum(r["unpinned_alerts"] for r in mine),
            "seconds_case_language_median": statistics.median(times) if times else None,
            "seconds_case_language_total": round(sum(times), 1),
            "seconds_all_languages_median": statistics.median(times_all) if times_all else None,
            "seconds_all_languages_total": round(sum(times_all), 1),
        }
        lines.append(f"== {NAMES[language]}: {json.dumps(report[language], ensure_ascii=False)}")
        for r in mine:
            lines.append(f"{r['case']} {r['ghsa_id']} label={r['case_label']}/{r['weakness_kind']} "
                         f"status={r['status']['pre']}/{r['status']['post']} stratum={r['stratum']} "
                         f"detected={r['detected']} post_reported={r['post_reported']} units={r['units']['pre']}/{r['units']['post']} "
                         f"at_labels={r['units_at_labels']['pre']}/{r['units_at_labels']['post']} "
                         f"locations={[(loc['file'], loc['start'], loc['end'], loc['mapping'], loc['detected'], loc['post_reported'], loc['pre_alerts_in_file']) for loc in r['locations']]}")
    (base / f"{prefix}.json").write_text(json.dumps({"report": report, "cases": rows}, indent=1, ensure_ascii=False) + "\n",
                                         encoding="utf-8")
    (base / f"{prefix}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main(sys.argv[1:])
