"""Regression checks for the comparator, not substitutes for running CodeQL."""

import copy
from pathlib import Path
import tempfile
import unittest

from check import Expectation, RULE, compare_results, location_key, read_expectations, verify_standard_queries


def result(line=7, uri="case.py", rule=RULE, message="wrapper run -> os.system"):
    return {
        "ruleId": rule,
        "message": {"text": message},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": uri}, "region": {"startLine": line},
        }}],
    }


class ComparatorChecks(unittest.TestCase):
    def setUp(self):
        self.marks = {
            ("case.py", 7): Expectation(True, "run", ("system",)),
            ("case.py", 8): Expectation(False),
        }
        self.source = Path(__file__).resolve().parent / "python"

    def compare(self, results, **run_fields):
        return compare_results({"runs": [{"results": results, **run_fields}]}, self.marks, self.source)

    def test_exact_result_and_unrelated_standard_alert(self):
        failures, _, total = self.compare([result(), result(8, rule="py/command-line-injection")])
        self.assertEqual((failures, total), ([], 1))

    def test_missing_result_fails(self):
        self.assertTrue(self.compare([])[0])

    def test_duplicate_result_fails(self):
        self.assertTrue(self.compare([result(), result()])[0])

    def test_negative_mark_and_unmarked_line_fail(self):
        for line in (8, 99):
            with self.subTest(line=line):
                self.assertTrue(self.compare([result(), result(line)])[0])

    def test_wrong_file_fails(self):
        self.assertTrue(self.compare([result(uri="other.py")])[0])

    def test_message_must_name_function_and_sink(self):
        for message in ("run", "system", ""):
            with self.subTest(message=message):
                self.assertTrue(self.compare([result(message=message)])[0])

    def test_all_sarif_runs_are_checked(self):
        document = {"runs": [{"results": [result()]}, {"results": [result(99)]}]}
        self.assertTrue(compare_results(document, self.marks, self.source)[0])

    def test_failed_invocation_fails_even_with_expected_alerts(self):
        self.assertTrue(self.compare([result()], invocations=[{"executionSuccessful": False}])[0])

    def test_empty_sarif_fails(self):
        with self.assertRaises(ValueError):
            compare_results({"runs": []}, self.marks, self.source)

    def test_absolute_and_encoded_uri(self):
        location = result(uri=(self.source / "some file.py").as_uri())["locations"][0]
        self.assertEqual(location_key(location, {}, self.source), ("some file.py", 7))

    def test_source_base_uri(self):
        location = copy.deepcopy(result()["locations"][0])
        location["physicalLocation"]["artifactLocation"]["uriBaseId"] = "%SRCROOT%"
        run = {"originalUriBaseIds": {"%SRCROOT%": {"uri": self.source.as_uri() + "/"}}}
        self.assertEqual(location_key(location, run, self.source), ("case.py", 7))

    def test_escaping_source_uri_fails(self):
        location = result(uri="../outside.py")["locations"][0]
        with self.assertRaises(ValueError):
            location_key(location, {}, self.source)

    def test_missing_primary_location_fails(self):
        item = result()
        item["locations"] = []
        self.assertTrue(self.compare([item])[0])

    def test_rule_index_is_resolved(self):
        item = result()
        del item["ruleId"]
        item["ruleIndex"] = 0
        failures, _, _ = self.compare([item], tool={"driver": {"rules": [{"id": RULE}]}})
        self.assertEqual(failures, [])

    def test_fixture_annotations_parse_without_importing_sources(self):
        marks = read_expectations(self.source)
        self.assertGreater(sum(mark.alert for mark in marks.values()), 20)

    def test_query_placeholder_or_tampering_fails_before_scanning(self):
        # Temporary writes stay under the allowed pack's tests directory.
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temporary:
            pack = Path(temporary)
            (pack / "queries").mkdir()
            (pack / "queries" / "CommandInjection.ql").write_text("// invalid bytes\n")
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                verify_standard_queries(pack)


if __name__ == "__main__":
    unittest.main()
