"""Recorded deviations of the Wave C execution lock: synthetic manifests and the published lock."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "experiments/wave-c/verify_freeze_with_deviations.py"
FREEZE = ROOT / "experiments/v03-interprocedural-guard/scripts/verify_freeze.py"
LOCK = "experiments/wave-c/EXECUTION_LOCK.sha256"
RECORD = "experiments/wave-c/EXECUTION_LOCK_DEVIATIONS.json"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class RecordedDeviationTests(unittest.TestCase):
    """Synthetic files only: a lock over three files, one of which changed after locking."""

    LOCKED = b"* text=auto eol=lf\n"
    CHANGED = b"* text=auto eol=lf\nnew/** -text\n"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.files = {
            "attributes.txt": self.LOCKED,
            "labels.csv": b"id,label\r\n1,fp\r\n",
            "src/run.py": b"print('synthetic')\n",
        }
        for name, data in self.files.items():
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            (self.root / name).write_bytes(data)
        self.write_manifest(
            "".join(f"{_sha256(data)}  {name}\n" for name, data in self.files.items())
        )
        (self.root / "attributes.txt").write_bytes(self.CHANGED)
        self.record = {
            "schema": "wave-c-execution-lock-deviations-v1",
            "manifest": {"path": "LOCK.sha256", "sha256": self.manifest_sha256()},
            "recorded": "2026-12-15",
            "approval": {"date": "2026-12-15", "scope": "synthetic"},
            "deviations": [
                {
                    "path": "attributes.txt",
                    "locked_sha256": _sha256(self.LOCKED),
                    "current_sha256": _sha256(self.CHANGED),
                    "cause": "Synthetic appended rule.",
                    "changed_by": [{"commit": "0" * 40}],
                    "evidence": {"path": "artifacts/synthetic/", "sha256sums_sha256": "1" * 64},
                }
            ],
        }
        self.write_record()

    def write_manifest(self, content: str) -> None:
        (self.root / "LOCK.sha256").write_text(content, encoding="utf-8", newline="\n")

    def manifest_sha256(self) -> str:
        return _sha256((self.root / "LOCK.sha256").read_bytes())

    def write_record(self, record: dict | None = None) -> None:
        text = json.dumps(self.record if record is None else record, indent=2)
        (self.root / "DEVIATIONS.json").write_text(text, encoding="utf-8", newline="\n")

    def run_cli(self, script: Path = SCRIPT):
        extra = ["--deviations", "DEVIATIONS.json"] if script == SCRIPT else []
        return subprocess.run(
            [sys.executable, str(script), "--root", str(self.root), "--manifest", "LOCK.sha256"]
            + extra,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def assert_rejected(self, reason: str):
        result = self.run_cli()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(reason, result.stderr)
        return result

    def test_accepts_exactly_the_recorded_deviation_and_prints_the_record_hash(self):
        result = self.run_cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        record_sha256 = _sha256((self.root / "DEVIATIONS.json").read_bytes())
        self.assertIn(f"sha256={record_sha256} (1 recorded)", result.stdout)
        self.assertIn(
            f"Accepted recorded deviation: attributes.txt locked={_sha256(self.LOCKED)}"
            f" current={_sha256(self.CHANGED)}",
            result.stdout,
        )
        self.assertIn("Verified 3 files: 2 match the manifest, 1 accepted", result.stdout)
        # The original verifier is unchanged and still reports the same file.
        original = self.run_cli(FREEZE)
        self.assertNotEqual(original.returncode, 0)
        self.assertIn("Hash mismatch: attributes.txt", original.stderr)

    def test_rejects_a_current_hash_other_than_the_recorded_one(self):
        (self.root / "attributes.txt").write_bytes(self.CHANGED + b"other/** -text\n")
        result = self.assert_rejected("outside the recorded deviation: attributes.txt")
        self.assertNotIn("Verified", result.stdout)

    def test_rejects_any_other_changed_file_and_reports_every_mismatch(self):
        (self.root / "src/run.py").write_bytes(b"print('changed')\n")
        (self.root / "labels.csv").write_bytes(b"id,label\n1,fp\n")
        result = self.assert_rejected("Hash mismatch: src/run.py")
        self.assertIn("Hash mismatch: labels.csv", result.stderr)

    def test_rejects_a_stale_deviation_whose_file_matches_the_lock_again(self):
        (self.root / "attributes.txt").write_bytes(self.LOCKED)
        self.assert_rejected("Stale deviation: attributes.txt matches the lock again")

    def test_rejects_a_deviation_for_a_path_the_manifest_does_not_lock(self):
        (self.root / "notes.txt").write_bytes(b"unlocked\n")
        record = copy.deepcopy(self.record)
        extra = copy.deepcopy(record["deviations"][0])
        extra.update(path="notes.txt", current_sha256=_sha256(b"unlocked\n"))
        record["deviations"].append(extra)
        self.write_record(record)
        self.assert_rejected("Deviation for a path not in the manifest: notes.txt")

    def test_rejects_a_record_bound_to_another_manifest(self):
        # Re-locking the changed file in place would make the old lock pass; the binding catches it.
        lines = (self.root / "LOCK.sha256").read_text(encoding="utf-8").splitlines()
        lines[0] = f"{_sha256(self.CHANGED)}  attributes.txt"
        self.write_manifest("\n".join(lines) + "\n")
        self.assert_rejected("bound to a different manifest")

    def test_rejects_a_deviation_that_records_another_locked_hash(self):
        record = copy.deepcopy(self.record)
        record["deviations"][0]["locked_sha256"] = _sha256(b"something else\n")
        self.write_record(record)
        self.assert_rejected("Deviation records a different locked hash: attributes.txt")

    def test_rejects_a_missing_locked_file(self):
        (self.root / "src/run.py").unlink()
        self.assert_rejected("Missing or unreadable file: src/run.py")

    def test_rejects_malformed_records(self):
        def mutate(change):
            record = copy.deepcopy(self.record)
            change(record)
            return record

        def duplicate(record):
            record["deviations"].append(copy.deepcopy(record["deviations"][0]))

        cases = {
            "Duplicate deviation": mutate(duplicate),
            "unknown fields ['note']": mutate(lambda r: r["deviations"][0].update(note="x")),
            "missing fields ['cause']": mutate(lambda r: r["deviations"][0].pop("cause")),
            "current_sha256 is not a SHA-256": mutate(
                lambda r: r["deviations"][0].update(current_sha256="F" * 64)
            ),
            "records no change": mutate(
                lambda r: r["deviations"][0].update(current_sha256=_sha256(self.LOCKED))
            ),
            "schema is not": mutate(lambda r: r.update(schema="v0")),
            "different manifest path": mutate(lambda r: r["manifest"].update(path="OTHER")),
            "Unsafe manifest path": mutate(
                lambda r: r["deviations"][0].update(path="../outside.txt")
            ),
            "full commit id": mutate(lambda r: r["deviations"][0].update(changed_by=[{}])),
        }
        for reason, record in cases.items():
            with self.subTest(reason=reason):
                self.write_record(record)
                self.assert_rejected(reason)
        (self.root / "DEVIATIONS.json").write_text("{not json", encoding="utf-8")
        self.assertNotEqual(self.run_cli().returncode, 0)

    def test_manifest_rules_match_verify_freeze(self):
        (self.root / "attributes.txt").write_bytes(self.LOCKED)
        entry = f"{_sha256(self.files['src/run.py'])}  src/run.py\n"
        no_deviations = {**self.record, "deviations": []}
        for content, reason in (
            (entry.replace("src/run.py", "../outside.py"), "Unsafe manifest path"),
            (entry + entry, "Duplicate manifest path"),
            (entry + entry.replace("src/run.py", "./src/run.py"), "Duplicate manifest path"),
            ("", "Empty manifest"),
            ("invalid entry\n", "Malformed manifest entry"),
        ):
            with self.subTest(reason=reason):
                self.write_manifest(content)
                self.write_record(
                    {
                        **no_deviations,
                        "manifest": {"path": "LOCK.sha256", "sha256": self.manifest_sha256()},
                    }
                )
                for script in (SCRIPT, FREEZE):
                    result = self.run_cli(script)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(reason, result.stderr)
        self.write_manifest(entry)
        self.write_record(
            {**no_deviations, "manifest": {"path": "LOCK.sha256", "sha256": self.manifest_sha256()}}
        )
        for script in (SCRIPT, FREEZE):
            with self.subTest(script=script.name):
                result = self.run_cli(script)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Verified 1 files", result.stdout)


class PublishedExecutionLockTests(unittest.TestCase):
    # Verified on 2026-12-15 (EXECUTION_LOCK_DEVIATIONS.md); the published lock is never rewritten.
    LOCK_SHA256 = "ceb3a51e13ad7e9b1c94cc2f82f64c9c766c4ae6ab81b1923622dec8b5f6ec1b"
    VERIFIED = [
        (
            ".gitattributes",
            "bc6cd6a0d84b530c1882e12a171049973e2ae3049bb586e231fb14d0e2d883ac",
            "f8762a2148f56061d78589840d9ecf7e113c08380421b55b4cc809555e322fc8",
        )
    ]

    def test_published_lock_passes_only_through_its_recorded_deviation(self):
        record = json.loads((ROOT / RECORD).read_bytes())
        self.assertEqual(_sha256((ROOT / LOCK).read_bytes()), self.LOCK_SHA256)
        self.assertEqual(record["manifest"]["sha256"], self.LOCK_SHA256)
        self.assertEqual(
            [(d["path"], d["locked_sha256"], d["current_sha256"]) for d in record["deviations"]],
            self.VERIFIED,
        )
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--manifest", LOCK, "--deviations", RECORD],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Accepted recorded deviation: .gitattributes", result.stdout)
        self.assertIn("Verified 98 files: 97 match the manifest, 1 accepted", result.stdout)


if __name__ == "__main__":
    unittest.main()
