"""Scan a GitHub source with multi-cwe-v0.8 through the API and require CWE-22 as one family.

    python experiments/diagnostics/scan_one_family.py --api http://localhost:8000 \
        --github adeyosemanputra/pygoat@2aa4cc14f251e4a780e94e200aed6b36a5b15c21 \
        --expect experiments/diagnostics/expected/one-family-pygoat.json \
        --output artifacts/one-family-pygoat.json

    # A source with JavaScript only:
    ... --github visionmedia/send@463d1c92267d0b84e5df27f2aecad62859d5a57b --languages javascript \
        --expect experiments/diagnostics/expected/one-family-send.json ...

    # A scan that already exists (a local snapshot the API cannot fetch), checked the same way:
    ... --scan SCAN_ID --expect experiments/diagnostics/expected/one-family-six-families.json ...

The profile is passed explicitly: a request without one keeps the API's default,
command-injection-v0.1 (scan_parity.py checks that case). Required:
  - the API ran multi-cwe-v0.8: the scan, its report and its composition record say so, and the
    composition pins path-traversal-v0.2 and path-traversal-js-v0.2 for CWE-22;
  - the scan and the report hold one CWE-22 family, path-traversal, with a completed run and a
    report row for each language of --languages, each naming that language's member profile;
  - every CWE-22 candidate names its language and member; no JavaScript CWE-22 candidate is
    filtered (that member has no filter condition);
  - the SARIF export downloads, holds every stored result, and puts each CWE-22 result in a run of
    the pass codeql-path-traversal of its language;
  - with --expect: every expected CWE-22 candidate is in the report and every expected CWE-22 result
    in the downloaded SARIF, and no language with expected alerts returns zero. The expected alerts
    were pinned from scans stored during the CWE-22 study, by
    experiments/evaluation/cwe22js-ghsa-v0.7/v08-acceptance/make_expected_one_family.py.
Nothing of the scanned source is executed. Exit status 1 when a check fails.
"""

import argparse
import json
import sys
import time
import urllib.request
from pathlib import Path

PROFILE = "multi-cwe-v0.8"
COMPOSITION = "family-composition-v0.2"
FAMILY = "path-traversal"
PASS = "codeql-path-traversal"
MEMBERS = {"python": "path-traversal-v0.2", "javascript": "path-traversal-js-v0.2"}


def call(api, method, path, body=None):
    request = urllib.request.Request(
        api.rstrip("/") + "/api/v1" + path,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method=method,
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read())


def scan_through_api(api, github, timeout_seconds):
    owner_repo, commit = github.split("@")
    owner, repo = owner_repo.split("/")
    project = call(api, "POST", "/projects", {"name": f"one-family {owner}/{repo}"})
    body = {"source": {"kind": "github", "owner": owner, "repo": repo, "commit": commit}, "profile": PROFILE}
    accepted = call(api, "POST", f"/projects/{project['id']}/scans", body)
    return wait_and_read(api, accepted["scan_id"], timeout_seconds)


def wait_and_read(api, scan_id, timeout_seconds):
    deadline = time.monotonic() + timeout_seconds
    while (scan := call(api, "GET", f"/scans/{scan_id}"))["status"] in {"queued", "running"}:
        if time.monotonic() > deadline:
            raise TimeoutError(f"Scan still {scan['status']} after {timeout_seconds} s")
        time.sleep(10)
    report = call(api, "GET", f"/scans/{scan_id}/report")
    sarif = call(api, "GET", f"/scans/{scan_id}/report.sarif")
    return scan, report, sarif


def sarif_rows(sarif):
    """Every CWE-22 result of the export: [language, pass, rule, file, start line, start column]."""
    return [
        [run["properties"]["language"], run["tool"]["driver"]["name"], r["ruleId"],
         r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         r["locations"][0]["physicalLocation"]["region"]["startLine"],
         r["locations"][0]["physicalLocation"]["region"].get("startColumn")]
        for run in sarif.get("runs", []) for r in run.get("results", [])
        if r["properties"]["securityTriage"]["analysisFamily"] == FAMILY
    ]


def check(scan, report, sarif, languages=tuple(MEMBERS), min_candidates=None, expected=None):
    """The checks of one multi-cwe-v0.8 scan, from what the API returned for it."""
    wanted = {language: MEMBERS[language] for language in languages}
    cwe_22 = [f for f in scan["families"] if f["cwe"] == "CWE-22"]
    runs = {run["language"]: run for family in cwe_22 for run in family["runs"]}
    reported = [f for f in report["families"] if f["cwe"] == "CWE-22"]
    rows = {row["language"]: row for family in reported for row in family["languages"]}
    candidates = [c for c in report["candidates"] if c["analysis_family"] == FAMILY]
    composition = report.get("composition") or {}
    members = [(m["family"], m["profile_id"]) for m in composition.get("members", []) if m["family"] == FAMILY]
    exported = sarif_rows(sarif)
    counts = {language: sum(c["language"] == language for c in candidates) for language in MEMBERS}
    checks = {
        "scan_completed": scan["status"] == "completed",
        "api_ran_the_profile": scan["profile"] == report["profile"] == PROFILE
        and composition.get("version") == COMPOSITION,
        "composition_pins_both_cwe_22_members": members == [(FAMILY, MEMBERS["python"]), (FAMILY, MEMBERS["javascript"])],
        "one_cwe_22_family_in_the_scan": [f["family"] for f in cwe_22] == [FAMILY],
        "a_completed_run_per_language": {lang: (runs[lang]["status"], runs[lang]["profile_id"]) for lang in wanted if lang in runs}
        == {lang: ("completed", member) for lang, member in wanted.items()}
        and all(MEMBERS.get(lang) == run["profile_id"] for lang, run in runs.items()),
        "one_cwe_22_family_in_the_report": [f["family"] for f in reported] == [FAMILY],
        "a_report_row_per_language": {lang: rows[lang]["profile_id"] for lang in wanted if lang in rows} == wanted,
        "candidates_name_their_member": all(MEMBERS.get(c["language"]) == c["profile_id"] for c in candidates),
        "javascript_cwe_22_kept": not any(c["language"] == "javascript" and c["disposition"] == "filtered"
                                          for c in candidates),
        "sarif_holds_every_result": sarif.get("version") == "2.1.0"
        and sum(len(run.get("results", [])) for run in sarif.get("runs", [])) == report["stages"]["raw_alerts"],
        "sarif_cwe_22_in_the_pass_of_its_language": all(row[1] == PASS and row[0] in MEMBERS for row in exported),
    }
    for language, minimum in (min_candidates or {}).items():
        checks[f"at_least_{minimum}_{language}_cwe_22_candidates"] = counts.get(language, 0) >= minimum
    if expected is not None:
        have = {(c["language"], c["path"], c["start_line"]) for c in candidates}
        got = {(row[0], *row[2:]) for row in exported}
        want_candidates = {tuple(c) for c in expected["candidates"]}
        want_results = {tuple(r) for r in expected["sarif_results"]}
        alerting = {c[0] for c in expected["candidates"]}
        checks["expected_candidates_in_the_report"] = want_candidates <= have
        checks["expected_results_in_the_downloaded_sarif"] = want_results <= got
        checks["no_language_with_expected_alerts_returns_zero"] = all(
            counts[lang] > 0 and any(row[0] == lang for row in exported) for lang in alerting)
    return {
        "scan_id": scan["id"], "profile": scan["profile"], "status": scan["status"],
        "cwe_22_runs": {lang: (run["status"], run["profile_id"], run["units"]) for lang, run in runs.items()},
        "cwe_22_report_rows": {lang: (row["profile_id"], row["status"], row["candidates"], row["filtered"])
                               for lang, row in rows.items()},
        "cwe_22_candidates": counts,
        "cwe_22_sarif_results": {lang: sum(row[0] == lang for row in exported) for lang in MEMBERS},
        "sarif_results": sum(len(run.get("results", [])) for run in sarif.get("runs", [])),
        "checks": checks,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--github", help="owner/repo@commit (40 hex characters)")
    source.add_argument("--scan", help="ID of a multi-cwe-v0.8 scan that already exists")
    parser.add_argument("--languages", default="python,javascript", help="languages that must have a CWE-22 run")
    parser.add_argument("--expect", type=Path, help="expected CWE-22 alerts (experiments/diagnostics/expected/)")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=3600)
    parser.add_argument("--min-candidates", action="append", default=[], help="e.g. python=1")
    args = parser.parse_args(argv)
    minimum = {lang: int(count) for lang, count in (item.split("=") for item in args.min_candidates)}
    languages = tuple(args.languages.split(","))
    expected = json.loads(args.expect.read_text(encoding="utf-8")) if args.expect else None
    if expected is not None and args.github and expected["source"] != args.github:
        parser.error(f"{args.expect} pins {expected['source']}, not {args.github}")
    if args.github:
        scan, report, sarif = scan_through_api(args.api, args.github, args.timeout)
    else:
        scan, report, sarif = wait_and_read(args.api, args.scan, args.timeout)
    result = {"source": args.github or f"scan {args.scan}",
              **check(scan, report, sarif, languages, minimum, expected)}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    failed = [name for name, ok in result["checks"].items() if not ok]
    if failed:
        print("ONE-FAMILY CHECK FAILED:", ", ".join(failed), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
