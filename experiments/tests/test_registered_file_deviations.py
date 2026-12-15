"""The exception a recorded deviation of a registered pipeline file allows, and only that one.

The register checks in test_evaluation.py use it; they still fail for any change that is not
recorded with its exact file, hash pair and registration, including a later change of that file.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments" / "evaluation"))
import registered_deviations  # noqa: E402

RECORD = registered_deviations.load()
ENTRY = RECORD["deviations"][0]


def _recorded(**changes):
    args = {
        "relative": ENTRY["path"],
        "registered": ENTRY["registered_sha256"],
        "actual": ENTRY["current_sha256"],
        "registration": ENTRY["registrations"][0],
    }
    args.update(changes)
    return registered_deviations.recorded(RECORD, **args)


class RecordedDeviationTests(unittest.TestCase):
    def test_every_listed_registration_hashed_the_recorded_bytes(self):
        for entry in RECORD["deviations"]:
            # What defines a check (protocol, labels, scoring, exports) is never excused.
            self.assertFalse(entry["path"].startswith("experiments/"))
            for registration in entry["registrations"]:
                with self.subTest(path=entry["path"], registration=registration):
                    hashes = json.loads((ROOT / registration).read_bytes())["sha256"]
                    self.assertEqual(hashes[entry["path"]], entry["registered_sha256"])

    def test_only_the_exact_file_hash_pair_and_registration_is_excused(self):
        for registration in ENTRY["registrations"]:
            with self.subTest(registration=registration):
                self.assertTrue(_recorded(registration=registration))
        for reason, changes in (
            ("a later change of the same file", {"actual": "0" * 64}),
            ("another registered hash", {"registered": "1" * 64}),
            ("another file", {"relative": "backend/app/triage/assess.py"}),
            (
                "a registration outside the record",
                {"registration": "experiments/evaluation/independent/PREREGISTRATION.json"},
            ),
            ("no registration given", {"registration": None}),
        ):
            with self.subTest(reason=reason):
                self.assertFalse(_recorded(**changes))

    def test_an_unknown_record_schema_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "record.json"
            path.write_text(json.dumps({"schema": "other", "deviations": []}), encoding="utf-8")
            with self.assertRaises(ValueError):
                registered_deviations.load(path)


if __name__ == "__main__":
    unittest.main()
