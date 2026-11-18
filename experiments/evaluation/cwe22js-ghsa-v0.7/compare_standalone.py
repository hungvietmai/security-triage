"""CWE-22 JavaScript alerts of multi-cwe-v0.7 against CodeQL run alone with the same queries.

    python artifacts/cwe22js-eval/compare_standalone.py [--dev=DIR] [--out=NAME] NAME...

For each development source NAME and each language with an SSRF pass in DIR/NAME.json (default
dev-v07): the stored snapshot archive is fetched, and standalone_codeql_pt.sh creates a fresh
database of that language from those bytes and runs the pinned queries of path-traversal-js-v0.1 in a
throwaway container of the worker image, outside the application (no shared database, no other
pass). The application's CWE-22 alerts of that language are compared with the standalone SARIF
results as multisets of (rule, file, start line, start column, end line, end column); a region
without endLine ends on its start line, on both sides. Also compared: rule, file, region and
message of every exported SARIF result against CodeQL's own SARIF, each exported result's CWE
labels against the rule's tags, and the query hashes against the profile's. Writes
standalone/NAME.LANGUAGE.* and NAME.json (default compare-standalone). Unlabeled sources only;
nothing is executed. Run from the repository root.
"""

import hashlib
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = HERE / "standalone"
FAMILY = "path-traversal-js"
PASS = "codeql-path-traversal-js"
IMAGE = "security-triage-worker:v07-dev1"
SUFFIXES = {"python": (".py",), "javascript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".html", ".htm",
                                               ".vue", ".hbs", ".ejs", ".njk")}


def key(rule, uri, region):
    return (rule, uri, region["startLine"], region.get("startColumn"), region.get("endLine", region["startLine"]),
            region.get("endColumn"))


def app_alerts(data, language):
    """The application's SSRF alerts of one language, read from the run that reported them."""
    found = Counter()
    for run in data["sarif"]["runs"]:
        if run["tool"]["driver"]["name"] != PASS or run["properties"]["language"] != language:
            continue
        for r in run["results"]:
            location = r["locations"][0]["physicalLocation"]
            found[key(r["ruleId"], location["artifactLocation"]["uri"], location["region"])] += 1
    return found


def stored_alerts(data, language):
    """The same from the stored units (file paths of the language's files)."""
    found = Counter()
    for u in data["units"]:
        if u["analysis_family"] != FAMILY:
            continue
        for f in u["findings"]:
            if not f["file_path"].endswith(SUFFIXES[language]):
                continue
            found[(f["rule_id"], f["file_path"], f["start_line"], f["start_column"],
                   f["end_line"] if f["end_line"] is not None else f["start_line"], f["end_column"])] += 1
    return found


def sarif_alerts(sarif):
    found = Counter()
    for run in sarif["runs"]:
        for result in run.get("results", []):
            location = result["locations"][0]["physicalLocation"]
            found[key(result["ruleId"], location["artifactLocation"]["uri"], location["region"])] += 1
    return found


def sarif_results(sarif, language=None):
    """(rule, file, region, message) of every result; of the SSRF pass of one language if named."""
    found = Counter()
    for run in sarif["runs"]:
        if language is not None and (run["tool"]["driver"]["name"] != PASS
                                     or run["properties"]["language"] != language):
            continue
        for result in run.get("results", []):
            location = result["locations"][0]["physicalLocation"]
            found[key(result["ruleId"], location["artifactLocation"]["uri"], location["region"])
                  + (result["message"]["text"],)] += 1
    return found


def rule_cwes(sarif):
    tags = {}
    for run in sarif["runs"]:
        for rule in run["tool"]["driver"].get("rules", []):
            tags[rule["id"]] = sorted(tag.rsplit("/", 1)[-1] for tag in rule.get("properties", {}).get("tags", [])
                                      if tag.startswith("external/cwe/"))
    return tags


def main(args):
    options = dict(arg[2:].split("=", 1) for arg in args if arg.startswith("--"))
    names = [arg for arg in args if not arg.startswith("--")]
    dev, result = options.get("dev", "dev-v07"), options.get("out", "compare-standalone")
    OUT.mkdir(exist_ok=True)
    (OUT / "standalone_codeql_pt.sh").write_bytes((HERE / "standalone_codeql_pt.sh").read_bytes().replace(b"\r\n", b"\n"))
    rows, ok = {}, True
    for name in names:
        data = json.loads((HERE / dev / f"{name}.json").read_text(encoding="utf-8"))
        runs = {(r["language"], r["tool"]): r["status"] for r in data["scan"]["tool_runs"]}
        snapshot = data["scan"]["snapshot"]
        archive = OUT / f"{name}.tgz"
        if not (archive.exists() and hashlib.sha256(archive.read_bytes()).hexdigest() == snapshot["sha256"]):
            with (ROOT / "artifacts/cwe89-eval/snapshot_bytes.py").open("rb") as script:
                archive.write_bytes(subprocess.run(
                    ["docker", "compose", "exec", "-T", "api", "python", "-", snapshot["id"]],
                    stdin=script, capture_output=True, check=True).stdout)
            assert hashlib.sha256(archive.read_bytes()).hexdigest() == snapshot["sha256"]
        for language in ("javascript",):
            label = f"{name}/{language}"
            if (language, PASS) not in runs:
                rows[label] = {"pass_run": False}
                continue
            profile = json.loads((ROOT / f"profiles/path-traversal-js-v0.1/{language}.json").read_text(encoding="utf-8"))
            stem = OUT / f"{name}.{language}"
            # A standalone run of the same snapshot bytes is made once and reused.
            if not Path(f"{stem}.sarif").exists():
                subprocess.run(["docker", "run", "--rm", "--entrypoint", "sh", "-v", f"{OUT.as_posix()}:/in:ro",
                                "-v", f"{OUT.as_posix()}:/out", IMAGE, "/in/standalone_codeql_pt.sh",
                                f"/in/{name}.tgz", name, language],
                               check=True, env={**os.environ, "MSYS_NO_PATHCONV": "1"})
            hashes = dict(line.split()[::-1] for line in Path(f"{stem}.queries.sha256").read_text(encoding="utf-8").splitlines())
            raw = json.loads(Path(f"{stem}.sarif").read_text(encoding="utf-8"))
            standalone = sarif_alerts(raw)
            mine = app_alerts(data, language)
            stored = stored_alerts(data, language)
            exported = sarif_results(data["sarif"], language)
            tags = rule_cwes(raw)
            labels = [(r["ruleId"], sorted(r["properties"]["securityTriage"]["reportedCwes"]))
                      for run in data["sarif"]["runs"]
                      if run["tool"]["driver"]["name"] == PASS and run["properties"]["language"] == language
                      for r in run["results"]]
            row = {
                "pass_run": True,
                "app_pass_run": runs[(language, PASS)],
                "query_hashes_equal_profile": hashes == profile["codeql_query_sha256"],
                "app_alerts": sum(mine.values()),
                "stored_alerts": sum(stored.values()),
                "standalone_alerts": sum(standalone.values()),
                "equal": mine == standalone,
                "stored_equal_export": stored == mine,
                "only_in_app": sorted(map(list, (mine - standalone).elements())),
                "only_standalone": sorted(map(list, (standalone - mine).elements())),
                "export_equals_codeql_sarif": exported == sarif_results(raw),
                "export_cwe_labels_equal_rule_tags": all(tags.get(rule) == cwes for rule, cwes in labels),
                "by_rule": dict(Counter(k[0] for k in mine.elements())),
                "timing": json.loads(Path(f"{stem}.timing.json").read_text(encoding="utf-8")),
            }
            rows[label] = row
            ok &= (row["equal"] and row["stored_equal_export"] and row["query_hashes_equal_profile"]
                   and row["export_equals_codeql_sarif"] and row["export_cwe_labels_equal_rule_tags"])
            print(label, "equal" if row["equal"] else "DIFFERENT", row["app_alerts"], row["standalone_alerts"],
                  row["by_rule"], flush=True)
    (HERE / f"{result}.json").write_text(json.dumps({"scans": dev, "sources": rows}, indent=1), encoding="utf-8")
    print("ALL EQUAL" if ok else "SOME DIFFERENT")
    return ok


if __name__ == "__main__":
    sys.exit(0 if main(sys.argv[1:]) else 1)
