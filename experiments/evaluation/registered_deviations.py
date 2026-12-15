"""Recorded deviations of registered pipeline files (REGISTERED_FILE_DEVIATIONS.json).

A registration hashes pipeline code before a check is scanned. When such a file changed afterwards
and the change was verified and approved, REGISTERED_FILE_DEVIATIONS.json names it. A recorded
deviation excuses exactly one file in exactly the listed registrations, and only while the file
still has the recorded current hash: any other change, of that file or of another, still fails.
"""

import json
from pathlib import Path
from typing import Any

RECORD = Path(__file__).resolve().parent / "REGISTERED_FILE_DEVIATIONS.json"


def load(path: Path = RECORD) -> dict[str, Any]:
    record = json.loads(path.read_bytes())
    if record.get("schema") != "registered-file-deviations-v1":
        raise ValueError(f"{path}: unknown schema {record.get('schema')!r}")
    return record


def recorded(
    record: dict[str, Any],
    relative: str,
    registered: str,
    actual: str,
    registration: str | None,
) -> bool:
    """Whether this exact change of `relative` under `registration` is a recorded deviation."""
    if registration is None:
        return False
    return any(
        entry["path"] == relative
        and entry["registered_sha256"] == registered
        and entry["current_sha256"] == actual
        and registration in entry["registrations"]
        for entry in record["deviations"]
    )
