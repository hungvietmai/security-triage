"""Verify the Wave C execution lock, accepting only mismatches recorded as verified deviations.

Every manifest entry is checked as verify_freeze.py checks it: the same line format, path safety,
duplicate and empty-manifest rules and the same SHA-256 of the file bytes (its local_path and sha256
are imported, not copied). Unlike verify_freeze.py it reports every mismatch instead of the first.

A mismatch passes only when the deviation record names the same path, the hash the manifest locks
and the file's current hash. The record is bound to the manifest by the manifest's SHA-256. These
fail: any other mismatch, a missing file, a recorded deviation whose file changed again or matches
the lock again, a deviation for a path the manifest does not lock, and a record for a different
manifest. The lock and verify_freeze.py stay unchanged.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERIFY_FREEZE = ROOT / "experiments/v03-interprocedural-guard/scripts/verify_freeze.py"
SCHEMA = "wave-c-execution-lock-deviations-v1"
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
RECORD_FIELDS = {"schema", "manifest", "recorded", "approval", "deviations"}
MANIFEST_REQUIRED = {"path", "sha256"}
MANIFEST_OPTIONAL = {"published_commit", "workflow_run_id"}
DEVIATION_REQUIRED = {"path", "locked_sha256", "current_sha256", "cause", "changed_by", "evidence"}
DEVIATION_OPTIONAL = {"locked_blob", "current_blob", "last_commit_with_locked_bytes", "effect"}


def _load_verify_freeze():
    spec = importlib.util.spec_from_file_location("verify_freeze", VERIFY_FREEZE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verify_freeze = _load_verify_freeze()


def _fields(value, required: set[str], optional: set[str], what: str) -> None:
    if not isinstance(value, dict):
        raise ValueError(f"{what} must be an object")
    missing = sorted(required - value.keys())
    unknown = sorted(value.keys() - required - optional)
    if missing or unknown:
        raise ValueError(f"{what} has missing fields {missing} or unknown fields {unknown}")


def _text(value, what: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{what} must be a non-empty string")


def load_record(root: Path, record_name: str, manifest_name: str, manifest_sha256: str):
    """Return the recorded deviations by path; any structural problem is fatal."""
    record = json.loads(verify_freeze.local_path(root, record_name).read_bytes())
    _fields(record, RECORD_FIELDS, set(), "Deviation record")
    if record["schema"] != SCHEMA:
        raise ValueError(f"Deviation record schema is not {SCHEMA}")
    _fields(record["manifest"], MANIFEST_REQUIRED, MANIFEST_OPTIONAL, "Deviation record manifest")
    if record["manifest"]["path"] != manifest_name:
        raise ValueError("Deviation record names a different manifest path")
    if record["manifest"]["sha256"] != manifest_sha256:
        raise ValueError("Deviation record is bound to a different manifest (SHA-256 differs)")
    _text(record["recorded"], "Deviation record date")
    if not isinstance(record["approval"], dict) or not record["approval"]:
        raise ValueError("Deviation record approval must be a non-empty object")
    if not isinstance(record["deviations"], list):
        raise ValueError("Deviation record deviations must be a list")
    deviations: dict[str, dict] = {}
    for deviation in record["deviations"]:
        _fields(deviation, DEVIATION_REQUIRED, DEVIATION_OPTIONAL, "Deviation")
        name = deviation["path"]
        _text(name, "Deviation path")
        verify_freeze.local_path(root, name)
        for key in ("locked_sha256", "current_sha256"):
            if not isinstance(deviation[key], str) or not HEX64.fullmatch(deviation[key]):
                raise ValueError(f"Deviation {key} is not a SHA-256: {name}")
        if deviation["locked_sha256"] == deviation["current_sha256"]:
            raise ValueError(f"Deviation records no change: {name}")
        _text(deviation["cause"], f"Deviation cause of {name}")
        changes = deviation["changed_by"]
        if not isinstance(changes, list) or not changes:
            raise ValueError(f"Deviation changed_by must list the commits: {name}")
        for change in changes:
            if not isinstance(change, dict) or not HEX40.fullmatch(str(change.get("commit", ""))):
                raise ValueError(f"Deviation changed_by entries need a full commit id: {name}")
        evidence = deviation["evidence"]
        if not isinstance(evidence, dict) or not HEX64.fullmatch(
            str(evidence.get("sha256sums_sha256", ""))
        ):
            raise ValueError(f"Deviation evidence needs the SHA-256 of its checksum list: {name}")
        _text(evidence.get("path"), f"Deviation evidence path of {name}")
        if name in deviations:
            raise ValueError(f"Duplicate deviation: {name}")
        deviations[name] = deviation
    return deviations


def verify(root: Path, manifest_name: str, record_name: str) -> dict:
    manifest = verify_freeze.local_path(root, manifest_name)
    manifest_sha256 = verify_freeze.sha256(manifest)
    record_sha256 = verify_freeze.sha256(verify_freeze.local_path(root, record_name))
    deviations = load_record(root, record_name, manifest_name, manifest_sha256)
    seen: set[str] = set()
    names: set[str] = set()
    accepted: list[dict] = []
    errors: list[str] = []
    for line in manifest.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if not match:
            raise ValueError(f"Malformed manifest entry: {line}")
        expected, name = match.groups()
        path = verify_freeze.local_path(root, name)
        canonical = path.resolve().as_posix().casefold()
        if canonical in seen:
            raise ValueError(f"Duplicate manifest path: {name}")
        seen.add(canonical)
        names.add(name)
        deviation = deviations.get(name)
        try:
            actual = verify_freeze.sha256(path)
        except OSError as error:
            errors.append(f"Missing or unreadable file: {name} ({type(error).__name__})")
            continue
        if actual == expected:
            if deviation is not None:
                errors.append(f"Stale deviation: {name} matches the lock again")
        elif deviation is None:
            errors.append(f"Hash mismatch: {name}")
        elif deviation["locked_sha256"] != expected:
            errors.append(f"Deviation records a different locked hash: {name}")
        elif deviation["current_sha256"] != actual:
            errors.append(f"Hash mismatch outside the recorded deviation: {name} (now {actual})")
        else:
            accepted.append(deviation)
    if not seen:
        raise ValueError("Empty manifest")
    for name in sorted(deviations.keys() - names):
        errors.append(f"Deviation for a path not in the manifest: {name}")
    return {
        "manifest_sha256": manifest_sha256,
        "record_sha256": record_sha256,
        "recorded": len(deviations),
        "count": len(seen),
        "accepted": accepted,
        "errors": errors,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--manifest", default="experiments/wave-c/EXECUTION_LOCK.sha256")
    parser.add_argument("--deviations", default="experiments/wave-c/EXECUTION_LOCK_DEVIATIONS.json")
    args = parser.parse_args()
    try:
        result = verify(args.root, args.manifest, args.deviations)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Freeze verification failed: {error}\n")
    print(f"Manifest: {args.manifest} sha256={result['manifest_sha256']}")
    print(
        f"Deviation record: {args.deviations} sha256={result['record_sha256']}"
        f" ({result['recorded']} recorded)"
    )
    for deviation in result["accepted"]:
        print(
            f"Accepted recorded deviation: {deviation['path']}"
            f" locked={deviation['locked_sha256']} current={deviation['current_sha256']}"
        )
    if result["errors"]:
        parser.exit(
            1,
            "".join(f"Freeze verification failed: {error}\n" for error in result["errors"]),
        )
    matched = result["count"] - len(result["accepted"])
    print(
        f"Verified {result['count']} files: {matched} match the manifest,"
        f" {len(result['accepted'])} accepted as recorded deviations"
    )


if __name__ == "__main__":
    main()
