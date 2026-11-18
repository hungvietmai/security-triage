"""The CWE-78 JavaScript held-out bundle: frozen files intact, scores rebuilt from stored outputs.

experiments/evaluation/cwe78-js-ghsa-v0.4/ keeps copies of the measurement files that hold no
third-party code. These tests check the copies of the frozen files against FREEZE.json, the pinned
profile and evidence-pack files in the repository against the same record, and rebuild the scores
and tables in a temporary copy of the folder, with no access to the clones or archives outside Git.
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
BUNDLE = ROOT / "experiments" / "evaluation" / "cwe78-js-ghsa-v0.4"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def freeze() -> dict:
    return json.loads((BUNDLE / "FREEZE.json").read_text(encoding="utf-8"))


def run(*argv: str, cwd: Path) -> str:
    return subprocess.run([sys.executable, "-X", "utf8", "-I", *argv], cwd=cwd, check=True,
                          capture_output=True, encoding="utf-8").stdout


class FrozenFilesTest(unittest.TestCase):
    def test_every_frozen_copy_matches_its_hash(self):
        own = freeze()["own_files"]
        self.assertEqual(len(own), 13)
        for name, digest in own.items():
            with self.subTest(file=name):
                self.assertEqual(sha256(BUNDLE / name), digest)

    def test_pinned_profile_and_pack_files_in_the_repository_match(self):
        record = freeze()
        pinned = {**record["profile_manifest"], **record["profile_files"], **record["pack_extra"]}
        self.assertIn("profiles/command-injection-v0.4/profile.json", pinned)
        self.assertIn("rules/codeql/command-injection-evidence-js-v0.1/CommandConstruction.qll", pinned)
        for name, digest in pinned.items():
            with self.subTest(file=name):
                self.assertEqual(sha256(ROOT / name), digest)

    def test_every_scan_ran_on_the_pinned_bytes_once(self):
        cases = json.loads((BUNDLE / "cases.json").read_text(encoding="utf-8"))["cases"]
        self.assertEqual(len(cases), 40)
        log = (BUNDLE / "runs" / "run.log").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(log), 80)
        for case in cases:
            for role in ("pre", "post"):
                with self.subTest(case=case["case"], role=role):
                    manifest = json.loads((BUNDLE / "runs" / case["case"] / role / "manifest.json")
                                          .read_text(encoding="utf-8"))
                    self.assertTrue(manifest["pinned_bytes"])
                    self.assertEqual(manifest["profile"], "command-injection-v0.4")
                    for name, digest in manifest["files"].items():
                        self.assertEqual(sha256(BUNDLE / "runs" / case["case"] / role / name), digest)


class RebuildTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.copy = Path(self.tmp.name) / "bundle"
        shutil.copytree(BUNDLE, self.copy, ignore=shutil.ignore_patterns("__pycache__"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_score_rebuilds_from_a_copy_of_the_folder_alone(self):
        out = Path(self.tmp.name) / "score.json"
        run(str(self.copy / "score.py"), "--json", str(out), cwd=self.copy)
        self.assertEqual(out.read_bytes(), (BUNDLE / "score.json").read_bytes())
        score = json.loads(out.read_text(encoding="utf-8"))
        # The integration decision the thesis reports.
        self.assertEqual(score["integration_rule"]["units_filtered_only_by_new_rule"], 0)
        self.assertFalse(score["integration_rule"]["integrate"])

    def test_tables_render_the_stored_score(self):
        text = run(str(self.copy / "tables.py"), str(BUNDLE / "score.json"), cwd=self.copy)
        self.assertEqual(text.replace("\r\n", "\n"),
                         (BUNDLE / "tables.md").read_text(encoding="utf-8").replace("\r\n", "\n"))

    def test_figures_rebuild_from_a_copy_of_the_folder_alone(self):
        out = Path(self.tmp.name) / "figures.json"
        run(str(self.copy / "figures.py"), "--json", str(out), cwd=self.copy)
        self.assertEqual(out.read_bytes(), (BUNDLE / "figures.json").read_bytes())
        figures = json.loads(out.read_text(encoding="utf-8"))
        # The figures the thesis cites for why G5 filtered nothing and for the wrong-merge re-reading.
        diagnostics = figures["diagnostics_on_completed_scans"]
        self.assertEqual((diagnostics["located_exec_calls"], diagnostics["proven"],
                          diagnostics["proven_with_a_candidate"]), (95, 19, 0))
        self.assertEqual(figures["wrong_merge_check"]["wrong_after_reading_the_sink"], 0)
        # No real vulnerable call was proven, so G5 could not filter one on this set.
        proofs = figures["proofs_at_vulnerable_calls"]
        self.assertEqual(proofs["known_vulnerable_sites"]["proven"], 0)
        self.assertEqual(proofs["units_labeled_vulnerable_or_undetermined"]["proven"], 0)
        # Why every in-scope candidate stays: 43 examined and not proven, 6 with the guard given up.
        scope = figures["g5_scope_breakdown"]
        self.assertEqual(scope["in_scope_candidates"], 49)
        self.assertEqual(scope["by_bucket"], {"examined_not_proven": 43,
                                              "insufficient_data:guard_gave_up_for_the_database": 6})
        self.assertEqual(len(scope["safe_units"]), 8)

    def test_site_review_rebuilds_its_ten_case_scores(self):
        (self.copy / "site-review" / "score-10-cases.json").unlink()
        run(str(self.copy / "site-review" / "site_review.py"), "score", cwd=self.copy)
        rebuilt = json.loads((self.copy / "site-review" / "score-10-cases.json").read_text(encoding="utf-8"))
        stored = json.loads((BUNDLE / "site-review" / "score-10-cases.json").read_text(encoding="utf-8"))
        self.assertEqual(rebuilt, stored)


if __name__ == "__main__":
    unittest.main()
