"""The figures of the multi-family extension: stored copies intact, every cited figure recomputed.

experiments/evaluation/multi-cwe-extension/ keeps byte copies of the result summaries behind section
3.3.4 (a), (c) and (d) of the thesis chapter 3. These tests need nothing outside Git.
"""

import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "experiments" / "evaluation" / "multi-cwe-extension"
NOT_COPIED = {"artifacts/cwe918-eval/ui-v06/pygoat.json"}


class StoredCopiesTest(unittest.TestCase):
    def test_every_copy_matches_the_hash_of_its_original(self):
        entries = {}
        for line in (BUNDLE / "SOURCES.sha256").read_text(encoding="utf-8").splitlines():
            digest, name = line.split(maxsplit=1)
            entries[name] = digest
        self.assertEqual(len(entries), 17)
        copied = {name: digest for name, digest in entries.items() if name not in NOT_COPIED}
        self.assertEqual(len(copied), 16)
        for name, digest in copied.items():
            with self.subTest(file=name):
                copy = BUNDLE / Path(name).relative_to("artifacts")
                self.assertEqual(hashlib.sha256(copy.read_bytes()).hexdigest(), digest)
        for name in NOT_COPIED:
            self.assertFalse((BUNDLE / Path(name).relative_to("artifacts")).exists(), name)


class FiguresTest(unittest.TestCase):
    def test_every_cited_figure_is_recomputed_from_the_copies(self):
        result = subprocess.run([sys.executable, "-X", "utf8", "-I", str(BUNDLE / "check_figures.py")],
                                capture_output=True, encoding="utf-8")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("43/43 figures match", result.stdout)
        self.assertNotIn("MISMATCH", result.stdout)


if __name__ == "__main__":
    unittest.main()
