"""The CWE-918 GHSA evaluation bundle: frozen files intact, final tables rebuilt from stored outputs.

experiments/evaluation/cwe918-ghsa-v0.6/ keeps byte-identical copies of the measurement files that
hold no third-party code. These tests check the copies against the two frozen hash lists and rebuild
the tables in a temporary copy of the folder, with no access to the runs or archives outside Git.
"""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "experiments" / "evaluation" / "cwe918-ghsa-v0.6"
PREFIX = "artifacts/cwe918-eval/ghsa/"


def frozen_entries():
    entries = {}
    for listing in ("PROTOCOL-GHSA-SSRF.sha256", "PROTOCOL-GHSA-SSRF-AMENDMENT-1.sha256"):
        for line in (BUNDLE / listing).read_text(encoding="utf-8").splitlines():
            digest, name = line.split(maxsplit=1)
            entries[name.lstrip("*")] = digest
    return entries


class FrozenFilesTest(unittest.TestCase):
    def test_every_copy_matches_its_frozen_hash(self):
        entries = frozen_entries()
        inside = {name[len(PREFIX):]: digest for name, digest in entries.items() if name.startswith(PREFIX)}
        self.assertGreaterEqual(len(inside), 60)
        for rel, digest in inside.items():
            with self.subTest(file=rel):
                self.assertEqual(hashlib.sha256((BUNDLE / rel).read_bytes()).hexdigest(), digest)

    def test_pinned_profiles_in_the_repository_match(self):
        outside = {name: digest for name, digest in frozen_entries().items() if not name.startswith(PREFIX)}
        self.assertEqual(sorted(outside), sorted([
            "profiles/multi-cwe-v0.6/profile.json", "profiles/ssrf-v0.1/DETECTION.md",
            "profiles/ssrf-v0.1/javascript.json", "profiles/ssrf-v0.1/profile.json",
            "profiles/ssrf-v0.1/python.json"]))
        for name, digest in outside.items():
            with self.subTest(file=name):
                self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest)


class RebuildTablesTest(unittest.TestCase):
    def test_tables_rebuild_from_a_copy_of_the_folder_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "bundle"
            shutil.copytree(BUNDLE, copy, ignore=shutil.ignore_patterns("tables.*", "__pycache__"))
            out = Path(tmp) / "out"
            subprocess.run([sys.executable, "-X", "utf8", "-I", str(copy / "rebuild_tables.py"), f"--out={out}"],
                           check=True, capture_output=True, encoding="utf-8")
            tables = json.loads((out / "tables.json").read_text(encoding="utf-8"))
        stored = json.loads((BUNDLE / "tables.json").read_text(encoding="utf-8"))
        self.assertEqual(tables, stored, "the rebuilt tables differ from the stored tables.json")
        python, javascript = tables["python"], tables["javascript"]
        self.assertEqual((python["advisories"], python["eligible_request_sink"]), (24, 20))
        self.assertEqual((javascript["advisories"], javascript["eligible_request_sink"]), (40, 23))
        self.assertEqual((python["complete_pairs"], python["partial_pairs"]), (20, 0))
        self.assertEqual((javascript["complete_pairs"], javascript["partial_pairs"]), (21, 2))
        self.assertEqual((python["detected"], python["missed_complete"]), (1, 19))
        self.assertEqual((javascript["detected"], javascript["missed_complete"]), (2, 19))
        self.assertEqual(tables["both_languages"]["question1"], "3/41")
        self.assertEqual(python["question2_detected_locations"], {"An toàn | equal | still_reported": 1})
        self.assertEqual(javascript["question2_detected_locations"], {"An toàn | equal | still_reported": 2})
        self.assertEqual((python["review_units"]["pre"], python["review_units"]["pre_unclassified"]), (5, 4))
        self.assertEqual((javascript["review_units"]["pre"], javascript["review_units"]["pre_unclassified"]), (33, 31))
        self.assertEqual((python["review_units"]["pre_commits_measured"],
                          javascript["review_units"]["pre_commits_measured"]), (24, 39))
        self.assertEqual((tables["both_languages"]["verified_missed_causes"],
                          tables["both_languages"]["undetected_reviewed"]), (22, 40))
        self.assertEqual(tables["both_languages"]["dataflow"], {"khớp/khớp": 3})
        seconds = tables["seconds_by_run_language"]
        self.assertEqual((seconds["python"]["create"]["median"], seconds["python"]["analyze"]["median"]), (10.3, 13.1))
        self.assertEqual((seconds["javascript"]["create"]["median"], seconds["javascript"]["analyze"]["median"]),
                         (11.0, 14.4))


if __name__ == "__main__":
    unittest.main()
