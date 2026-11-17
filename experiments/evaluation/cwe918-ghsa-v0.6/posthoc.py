"""Review material for the inconsistent cases of the CWE-918 GHSA measurement (protocol, section 8).

    python -X utf8 -I artifacts/cwe918-eval/ghsa/posthoc.py

Reads score.json, cases.json, labels.json and the stored runs; never runs a tool and never changes a
label. For every inconsistent case it gathers, from stored artifacts only:

- missed (eligible, measured, no alert at a labeled location): for each labeled location, whether its
  file is in the CodeQL database of the case language (runs/<pre>/<language>/extracted-files.txt),
  the alerts of the pinned rules in that file, and the code of the labeled span;
- detected with the patched location still reported: the mapping, the post-patch label and the code
  of the mapped lines;
- alerts in a labeled file but not at a labeled location;
- runs that are partial or failed: their process records (status, exit code, seconds).

Writes posthoc-material.json and posthoc-material.txt. The causes are judged by the reader and
recorded in posthoc.md, each marked verified (with the check made) or hypothesis.
"""

import io
import json
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def lines_of(archive, file):
    with tarfile.open(fileobj=io.BytesIO(Path(archive).read_bytes()), mode="r:gz") as bundle:
        try:
            member = bundle.getmember("src/" + file)
        except KeyError:
            return None
        return bundle.extractfile(member).read().decode("utf-8", errors="replace").splitlines()


def extracted(run_dir, language, file):
    listing = run_dir / language / "extracted-files.txt"
    if not listing.exists():
        return None
    return any(name.endswith("/source/src/" + file) for name in listing.read_text(encoding="utf-8").split())


def main():
    score = load(HERE / "score.json")
    cases = {c["case"]: c for c in load(HERE / "cases.json")}
    labels = {r["case"]: r for r in load(HERE / "labels.json")}
    material, text = [], []
    for row in score["cases"]:
        case, label = cases[row["case"]], labels[row["case"]]
        language = row["language"]
        names = {side: f"{case['repository'].replace('/', '__')}@{case[side + '_commit']}" for side in ("pre", "post")}
        archives = {side: HERE / "archives" / f"{names[side]}.tgz" for side in names}
        eligible = row["case_label"] == "labeled" and row["weakness_kind"] == "request_sink"
        kinds = []
        if eligible and row["stratum"] in ("complete", "partial") and not row["detected"]:
            kinds.append("missed")
        if eligible and row["detected"] and row["post_reported"]:
            kinds.append("patched_location_reported")
        if eligible and any(loc["pre_alerts_in_file"] and not loc["detected"] for loc in row["locations"]):
            kinds.append("alerts_in_labeled_file_elsewhere")
        if row["status"]["pre"] not in ("completed",) or row["status"]["post"] not in ("completed",):
            kinds.append("not_completed")
        if not kinds:
            continue
        entry = {"case": row["case"], "ghsa_id": row["ghsa_id"], "language": language, "kinds": kinds,
                 "weakness_kind": row["weakness_kind"], "case_label": row["case_label"], "status": row["status"],
                 "locations": []}
        for loc in row["locations"]:
            pre = lines_of(archives["pre"], loc["file"]) or []
            post = lines_of(archives["post"], loc["file"]) or []
            entry["locations"].append({
                "file": loc["file"], "span": [loc["start"], loc["end"]], "certainty": loc["certainty"],
                "post_label": loc["post"], "detected": loc["detected"], "mapping": loc["mapping"],
                "post_reported": loc["post_reported"],
                "in_database_pre": extracted(HERE / "runs" / names["pre"], language, loc["file"]),
                "in_database_post": extracted(HERE / "runs" / names["post"], language, loc["file"]),
                "pre_alerts_in_file": loc["pre_alerts_in_file"],
                "code_pre": pre[loc["start"] - 1:loc["end"]][:8],
                "code_post_mapped": [post[n - 1] for n in (loc["post_lines"] or [])[:8] if 0 < n <= len(post)],
            })
        for side in ("pre", "post"):
            result_path = HERE / "runs" / names[side] / "result.json"
            if result_path.exists():
                result = load(result_path)
                run = result.get("languages", {}).get(language, {})
                entry[f"processes_{side}"] = run.get("processes")
                entry[f"run_error_{side}"] = run.get("error") or result.get("preparation_error") or result.get(
                    "infrastructure_error", "")[:300]
        entry["advisory_summary"] = case["summary"]
        entry["label_notes"] = label.get("notes")
        material.append(entry)
        text.append(f"## {row['case']} ({language}) {kinds} status={row['status']}")
        text.append(f"   advisory: {case['summary']}")
        for loc in entry["locations"]:
            text.append(f"   {loc['file']}:{loc['span']} {loc['certainty']}/{loc['post_label']} detected={loc['detected']} "
                        f"post_reported={loc['post_reported']} mapping={loc['mapping']} in_db={loc['in_database_pre']} "
                        f"alerts_in_file={loc['pre_alerts_in_file']}")
            for code in loc["code_pre"][:4]:
                text.append(f"      | {code.strip()[:150]}")
    (HERE / "posthoc-material.json").write_text(json.dumps(material, indent=1, ensure_ascii=False), encoding="utf-8")
    (HERE / "posthoc-material.txt").write_text("\n".join(text) + "\n", encoding="utf-8")
    print(len(material), "inconsistent cases")


if __name__ == "__main__":
    main()
