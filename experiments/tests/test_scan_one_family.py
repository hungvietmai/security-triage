"""The checks CI runs on a multi-cwe-v0.8 scan (experiments/diagnostics/scan_one_family.py).

The scan, report and SARIF below are shaped like the API's answers for a source with Python and
JavaScript/TypeScript files; each test breaks one property the CI step must catch. No network.
"""

import copy
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("scan_one_family", ROOT / "experiments" / "diagnostics" / "scan_one_family.py")
assert _spec is not None and _spec.loader is not None
one = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(one)

MEMBERS = {"python": "path-traversal-v0.2", "javascript": "path-traversal-js-v0.2"}


def run(language, units):
    return {"language": language, "status": "completed", "profile_id": MEMBERS[language], "units": units}


def candidate(language, disposition="review"):
    return {"analysis_family": "path-traversal", "language": language, "profile_id": MEMBERS[language],
            "disposition": disposition, "path": "f", "start_line": 1}


def result(family, rule="r", uri="f", line=1, column=1):
    return {"ruleId": rule, "properties": {"securityTriage": {"analysisFamily": family}},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri},
                                                "region": {"startLine": line, "startColumn": column}}}]}


def answers():
    scan = {"id": "s", "status": "completed", "profile": "multi-cwe-v0.8", "families": [
        {"family": "command-injection", "cwe": "CWE-78", "runs": []},
        {"family": "path-traversal", "cwe": "CWE-22", "runs": [run("python", 2), run("javascript", 1)]},
    ]}
    report = {
        "profile": "multi-cwe-v0.8",
        "composition": {"version": "family-composition-v0.2", "members": [
            {"family": "command-injection", "profile_id": "command-injection-v0.3"},
            {"family": "path-traversal", "profile_id": MEMBERS["python"]},
            {"family": "path-traversal", "profile_id": MEMBERS["javascript"]},
        ]},
        "families": [{"family": "path-traversal", "cwe": "CWE-22", "languages": [
            {"language": "python", "profile_id": MEMBERS["python"], "status": "completed", "candidates": 2,
             "filtered": 0},
            {"language": "javascript", "profile_id": MEMBERS["javascript"], "status": "completed", "candidates": 1,
             "filtered": 0},
        ]}],
        "candidates": [candidate("python"), candidate("python"), candidate("javascript")],
        "stages": {"raw_alerts": 4},
    }
    sarif = {"version": "2.1.0", "runs": [
        {"tool": {"driver": {"name": "codeql-path-traversal"}}, "properties": {"language": "python"},
         "results": [result("path-traversal"), result("path-traversal")]},
        {"tool": {"driver": {"name": "codeql-path-traversal"}}, "properties": {"language": "javascript"},
         "results": [result("path-traversal")]},
        {"tool": {"driver": {"name": "codeql"}}, "properties": {"language": "python"},
         "results": [result("command-injection")]},
    ]}
    return scan, report, sarif


def failed(scan, report, sarif, **options):
    return sorted(name for name, ok in one.check(scan, report, sarif, **options)["checks"].items() if not ok)


class OneFamilyCheckTest(unittest.TestCase):
    def test_a_scan_with_one_cwe_22_family_in_both_languages_passes(self):
        self.assertEqual(failed(*answers(), min_candidates={"python": 1, "javascript": 1}), [])

    def test_a_scan_run_with_another_profile_fails(self):
        scan, report, sarif = answers()
        scan["profile"] = report["profile"] = "command-injection-v0.1"
        self.assertEqual(failed(scan, report, sarif), ["api_ran_the_profile"])

    def test_cwe_22_as_two_families_fails(self):
        scan, report, sarif = answers()
        javascript = copy.deepcopy(scan["families"][1])
        scan["families"][1]["runs"] = [run("python", 2)]
        javascript.update(family="path-traversal-js", runs=[run("javascript", 1)])
        scan["families"].append(javascript)
        self.assertIn("one_cwe_22_family_in_the_scan", failed(scan, report, sarif))

    def test_a_missing_or_incomplete_language_fails(self):
        scan, report, sarif = answers()
        scan["families"][1]["runs"][1]["status"] = "partial"
        report["families"][0]["languages"].pop()
        self.assertEqual(failed(scan, report, sarif), ["a_completed_run_per_language", "a_report_row_per_language"])

    def test_a_filtered_javascript_alert_or_a_lost_sarif_result_fails(self):
        scan, report, sarif = answers()
        report["candidates"][2]["disposition"] = "filtered"
        sarif["runs"][2]["results"] = []
        self.assertEqual(failed(scan, report, sarif), ["javascript_cwe_22_kept", "sarif_holds_every_result"])

    def test_too_few_candidates_fails(self):
        self.assertEqual(failed(*answers(), min_candidates={"javascript": 2}),
                         ["at_least_2_javascript_cwe_22_candidates"])


if __name__ == "__main__":
    unittest.main()


def expected():
    return {
        "candidates": [["python", "a.py", 3], ["javascript", "b.js", 5]],
        "sarif_results": [["python", "st/cwe-22/none", "a.py", 3, 1], ["javascript", "js/path-injection", "b.js", 5, 7]],
    }


def located():
    """answers() with places, rules and regions on the CWE-22 candidates and results."""
    scan, report, sarif = answers()
    places = [("python", "a.py", 3), ("python", "c.py", 9), ("javascript", "b.js", 5)]
    for c, (_, path, line) in zip(report["candidates"], places, strict=True):
        c.update(path=path, start_line=line)
    regions = [("st/cwe-22/none", "a.py", 3, 1), ("st/cwe-22/none", "c.py", 9, 1), ("js/path-injection", "b.js", 5, 7)]
    results = [r for run in sarif["runs"][:2] for r in run["results"]]
    for r, (rule, uri, line, column) in zip(results, regions, strict=True):
        r.update(ruleId=rule, locations=[{"physicalLocation": {"artifactLocation": {"uri": uri},
                                                               "region": {"startLine": line, "startColumn": column}}}])
    return scan, report, sarif


class ExpectedAlertsTest(unittest.TestCase):
    def test_the_expected_alerts_pass_in_the_report_and_the_sarif(self):
        self.assertEqual(failed(*located(), expected=expected()), [])

    def test_a_javascript_branch_that_returns_zero_fails(self):
        scan, report, sarif = located()
        report["candidates"] = report["candidates"][:2]
        sarif["runs"][1]["results"] = []
        self.assertEqual(failed(scan, report, sarif, expected=expected()), [
            "expected_candidates_in_the_report", "expected_results_in_the_downloaded_sarif",
            "no_language_with_expected_alerts_returns_zero", "sarif_holds_every_result"])

    def test_an_expected_alert_lost_in_the_sarif_alone_fails(self):
        scan, report, sarif = located()
        sarif["runs"][1]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] = 6
        self.assertEqual(failed(scan, report, sarif, expected=expected()), ["expected_results_in_the_downloaded_sarif"])

    def test_a_javascript_only_source_needs_no_python_run(self):
        scan, report, sarif = located()
        scan["families"][1]["runs"] = [run("javascript", 1)]
        report["families"][0]["languages"] = report["families"][0]["languages"][1:]
        self.assertEqual(failed(scan, report, sarif, languages=("javascript",)), [])
        self.assertIn("a_completed_run_per_language", failed(scan, report, sarif))
