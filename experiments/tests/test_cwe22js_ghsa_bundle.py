"""The CWE-22 JavaScript study bundle: frozen files intact, scores rebuilt from stored outputs.

experiments/evaluation/cwe22js-ghsa-v0.7/ keeps copies of the study's files that hold no third-party
code. These tests check the copies of the frozen files against FREEZE-INVENTORY.json and FREEZE.json,
the pinned profiles in the repository against FREEZE.json, every scan's stored files against its
manifest, and rebuild the held-out and development scores and the development run's score in a
temporary copy of the folder, with no access to the clones or archives outside Git.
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
BUNDLE = ROOT / "experiments" / "evaluation" / "cwe22js-ghsa-v0.7"
GHSA = BUNDLE / "ghsa"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def run(*argv: str, cwd: Path) -> str:
    return subprocess.run([sys.executable, "-X", "utf8", "-I", *argv], cwd=cwd, check=True,
                          capture_output=True, encoding="utf-8").stdout


class FrozenFilesTest(unittest.TestCase):
    def test_the_inventory_rule_was_frozen_before_the_advisories_were_fetched(self):
        record = load(GHSA / "FREEZE-INVENTORY.json")
        fetched = (GHSA / "advisories" / "fetched-at.txt").read_text(encoding="utf-8").strip()
        self.assertLess(record["frozen_at"], fetched)
        for name, digest in record["files"].items():
            with self.subTest(file=name):
                self.assertEqual(sha256(GHSA / name), digest)

    def test_every_file_of_the_second_freeze_matches(self):
        record = load(GHSA / "FREEZE.json")
        self.assertEqual(len(record["own_files"]), 14)
        for name, digest in record["own_files"].items():
            with self.subTest(file=name):
                self.assertEqual(sha256(GHSA / name), digest)
        for name, digest in record["profile_files"].items():
            with self.subTest(file=name):
                self.assertEqual(sha256(ROOT / name), digest)
        self.assertIn("profiles/path-traversal-js-v0.1/profile.json", record["profile_files"])

    def test_the_held_out_scans_ran_after_the_second_freeze_once_on_the_pinned_bytes(self):
        frozen = load(GHSA / "FREEZE.json")["frozen_at"]
        cases = load(GHSA / "cases-held_out.json")["cases"]
        log = (GHSA / "runs-held_out" / "run.log").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(log), 2 * len(cases))
        for case in cases:
            for role in ("pre", "post"):
                with self.subTest(case=case["case"], role=role):
                    folder = GHSA / "runs-held_out" / case["case"] / role
                    manifest = load(folder / "manifest.json")
                    self.assertGreater(manifest["started_at"], frozen)
                    self.assertTrue(manifest["pinned_bytes"])
                    self.assertEqual(manifest["profile"], "multi-cwe-v0.7")
                    for name, digest in manifest["files"].items():
                        self.assertEqual(sha256(folder / name), digest)

    def test_the_held_out_and_development_splits_share_no_repository(self):
        held_out = {c["repository"].lower() for c in load(GHSA / "cases-held_out.json")["cases"]}
        development = {c["repository"].lower() for c in load(GHSA / "cases-development.json")["cases"]}
        self.assertEqual(held_out & development, set())


class OneFamilyAcceptanceTest(unittest.TestCase):
    """The stored records of the multi-cwe-v0.8 acceptance say what the thesis cites (§3.3.6(f))."""

    ACCEPT = BUNDLE / "v08-acceptance"

    def test_every_development_input_gives_the_alerts_and_decisions_of_v0_7(self):
        rows = {**load(self.ACCEPT / "compare-v08.json")["rows"], **load(self.ACCEPT / "compare-v08-split.json")["rows"]}
        self.assertEqual(len(rows), 11)
        self.assertTrue(all(row["passed"] for row in rows.values()))
        runs = {name: sorted(row["one_cwe_22_family"].get("runs", {})) for name, row in rows.items()}
        self.assertEqual(runs["six-families-python"], ["python"])
        self.assertEqual(runs["six-families-js"], ["javascript"])
        self.assertEqual(runs["six-families"], ["javascript", "python"])
        self.assertEqual(sum(row["javascript_cwe_22"]["units"] for row in rows.values()), 10)
        self.assertTrue(load(self.ACCEPT / "compare-v07-new-image.json")["all_equal"])
        ghsa = load(self.ACCEPT / "compare-dev-v08.json")
        self.assertEqual((ghsa["snapshots"], ghsa["js_cwe_22_candidates"], ghsa["all_passed"]), (8, 41, True))

    def test_an_incomplete_javascript_run_leaves_the_python_results(self):
        faults = load(self.ACCEPT / "pt-faults-v08.json")
        self.assertEqual(len(faults), 4)
        for fault, result in faults.items():
            with self.subTest(fault=fault):
                self.assertTrue(result["passed"])
                self.assertEqual(result["cwe_22_families"], ["path-traversal"])
                self.assertTrue(result["python_cwe_22_equal_the_clean_scan"])

    def test_stored_v0_7_scans_open_and_replay_to_the_same_units(self):
        reads = load(self.ACCEPT / "stored-v07-reads.json")
        self.assertEqual((reads["scans"], reads["sarif_equal"], reads["report_equal_but_added_keys"]), (108, 108, 108))
        self.assertEqual(reads["problems"], [])
        replay = load(self.ACCEPT / "replay-held_out-compare.json")
        self.assertEqual((replay["scans"], replay["alerts"], replay["units"], replay["v08_filtered"]), (50, 72, 72, 0))
        self.assertTrue(replay["all_control_unit_keys_equal"] and replay["all_control_decisions_equal_api"])
        self.assertTrue(replay["all_v08_equal_v07_but_family"])


class RebuildTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.copy = Path(self.tmp.name) / "bundle"
        shutil.copytree(BUNDLE, self.copy, ignore=shutil.ignore_patterns("__pycache__"))

    def tearDown(self):
        self.tmp.cleanup()

    def _score(self, split: str, sites: str, units: str) -> bytes:
        out = Path(self.tmp.name) / f"score-{split}.json"
        ghsa = self.copy / "ghsa"
        run(str(ghsa / "score.py"), split, "--sites", str(ghsa / sites), "--units", str(ghsa / units),
            "--json", str(out), cwd=ghsa)
        return out.read_bytes()

    def test_the_held_out_score_rebuilds_from_a_copy_of_the_folder_alone(self):
        rebuilt = self._score("held_out", "sites-held_out.json", "unit-labels-held_out.json")
        self.assertEqual(rebuilt, (GHSA / "score-held_out.json").read_bytes())
        score = json.loads(rebuilt)
        # The family has no filter condition: nothing is filtered, filtering is not proposed.
        self.assertEqual(score["primary_pre_completed"]["filtered"]["units"], 0)
        self.assertFalse(score["integration_rule"]["enable_filtering"])

    def test_the_held_out_figures_rebuild_and_hold_the_reported_counts(self):
        out = Path(self.tmp.name) / "figures.json"
        ghsa = self.copy / "ghsa"
        run(str(ghsa / "figures.py"), "--json", str(out), cwd=ghsa)
        self.assertEqual(out.read_bytes(), (GHSA / "figures.json").read_bytes())
        score = load(GHSA / "score-held_out.json")
        table = score["primary_pre_completed"]
        alone = table["configurations"]["codeql_alone"]
        self.assertEqual((table["snapshots"], alone["review_items"], table["merged_units"]), (22, 11, 11))
        self.assertEqual((alone["known_sites_detected"], alone["known_sites"]), (7, 52))
        self.assertEqual((alone["cases_hit"], alone["cases_with_known_sites"]), (4, 15))
        self.assertEqual((alone["labeled_vulnerable"], alone["labeled_safe"],
                          alone["labeled_undetermined_or_disputed"]), (8, 1, 2))
        # The three configurations hold the same items: no merge across places, no filter.
        self.assertEqual(table["configurations"]["after_merge"], alone)
        self.assertEqual(table["configurations"]["after_adjudication"], alone)
        figures = json.loads(out.read_bytes())
        self.assertEqual(sorted(r["case"] for r in figures["excluded"]),
                         sorted(score["not_in_primary_table"]))
        self.assertEqual(sum(r["pre"]["units"] for r in figures["excluded"]), 26)

    def test_the_development_score_rebuilds(self):
        rebuilt = self._score("development", "sites-development.json", "unit-labels-development.json")
        self.assertEqual(rebuilt, (GHSA / "score-development.json").read_bytes())

    def test_the_standalone_development_run_rescores(self):
        (self.copy / "dev" / "dev-score.json").unlink()
        run(str(self.copy / "dev" / "dev_score.py"), cwd=self.copy / "dev")
        self.assertEqual(load(self.copy / "dev" / "dev-score.json"), load(BUNDLE / "dev" / "dev-score.json"))


if __name__ == "__main__":
    unittest.main()
