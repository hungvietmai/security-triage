"""Pin the CWE-22 alerts the one-family check must find, from scans stored during the CWE-22 study.

    python -X utf8 -I artifacts/cwe22js-eval/make_expected_one_family.py

For each source, the expected CWE-22 candidates (language, path, start line) and SARIF results
(language, rule, file, start line and column) are read from the stored multi-cwe-v0.8 scan and
required to equal the stored multi-cwe-v0.7 scan of the same bytes (family path-traversal-js for
JavaScript in v0.7), then written to experiments/diagnostics/expected/one-family-<name>.json.
  pygoat        development source of P2b, dev-v07/ and dev-v08/ (GitHub, Python and JavaScript)
  send          GHSA development split, visionmedia/send pre-patch commit (runs-development*/)
  six-families  the synthetic six-family input (local snapshot; Python and JavaScript alerts)
"""

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / "experiments" / "diagnostics" / "expected"
JS_EXT = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")


def results(sarif, families):
    return sorted(
        [run["properties"]["language"], r["ruleId"], r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         r["locations"][0]["physicalLocation"]["region"]["startLine"],
         r["locations"][0]["physicalLocation"]["region"].get("startColumn")]
        for run in sarif["runs"] for r in run["results"]
        if r["properties"]["securityTriage"]["analysisFamily"] in families)


def candidates(report, families, with_language):
    rows = []
    for c in report["candidates"]:
        if c["analysis_family"] in families:
            language = c["language"] if with_language else ("javascript" if c["path"].endswith(JS_EXT) else "python")
            rows.append([language, c["path"], c["start_line"]])
    return sorted(rows)


def pin(name, source, languages, old, new, provenance):
    v07 = {"candidates": candidates(old["report"], ("path-traversal", "path-traversal-js"), False),
           "sarif": results(old["sarif"], ("path-traversal", "path-traversal-js"))}
    v08 = {"candidates": candidates(new["report"], ("path-traversal",), True),
           "sarif": results(new["sarif"], ("path-traversal",))}
    assert v07 == v08, (name, v07, v08)
    record = {"source": source, "profile": "multi-cwe-v0.8", "languages": languages,
              "derived_from": provenance, "candidates": v08["candidates"], "sarif_results": v08["sarif"]}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"one-family-{name}.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(name, {lang: sum(c[0] == lang for c in v08["candidates"]) for lang in languages}, len(v08["sarif"]))


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def run_folder(folder):
    return {"report": load(folder / "report.json"), "sarif": load(folder / "report.sarif"),
            "manifest": load(folder / "manifest.json")}


def main():
    old, new = load(HERE / "dev-v07" / "pygoat.json"), load(HERE / "dev-v08" / "pygoat.json")
    pin("pygoat", "adeyosemanputra/pygoat@2aa4cc14f251e4a780e94e200aed6b36a5b15c21", ["python", "javascript"],
        old, new, {"v0.7_scan": old["scan"]["id"], "v0.8_scan": new["scan"]["id"],
                   "snapshot_sha256": new["scan"]["snapshot"]["sha256"]})
    case = "visionmedia__send@9c6ca9b2c0b8"
    old = run_folder(HERE / "ghsa" / "runs-development" / case / "pre")
    new = run_folder(HERE / "ghsa" / "runs-development-v08" / case / "pre")
    commit = new["manifest"]["source"]["commit"]
    assert commit == old["manifest"]["source"]["commit"] and old["manifest"]["pinned_bytes"] and new["manifest"]["pinned_bytes"]
    pin("send", f"visionmedia/send@{commit}", ["javascript"], old, new,
        {"v0.7_scan": old["manifest"]["scan_id"], "v0.8_scan": new["manifest"]["scan_id"],
         "snapshot_sha256": new["manifest"]["pinned_sha256"], "case": f"GHSA development split, {case}, pre-patch"})
    old, new = load(HERE / "dev-v07" / "six-families.json"), load(HERE / "dev-v08" / "six-families.json")
    pin("six-families", f"local snapshot {new['scan']['snapshot']['sha256']}", ["python", "javascript"], old, new,
        {"v0.7_scan": old["scan"]["id"], "v0.8_scan": new["scan"]["id"],
         "input": "experiments/evaluation/cwe22js-ghsa-v0.7/dev-input/six-families"})


if __name__ == "__main__":
    main()
