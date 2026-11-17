"""Inside a container of the worker image: check every snapshot with the application's own unpack.

    python /ghsa/preflight.py /ghsa/cases.json /ghsa/preflight.json

No tool runs. For each snapshot of each case: the archive's SHA-256 against cases.json, then
`app.scanners.acquisition.unpack` with the application's limits, then the profile languages present
(as app.workflows.scans.task decides them: a file with one of the language's extensions).
"""

import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path

from app.scanners.acquisition import MAX_FILES, MAX_UNPACKED, SOURCE_EXTENSIONS, list_source_files, unpack


def main(cases_path, out_path):
    cases = json.loads(Path(cases_path).read_text(encoding="utf-8"))
    results = []
    for case in cases:
        for side in ("pre", "post"):
            snapshot = case["snapshots"][side]
            name = f"{case['repository'].replace('/', '__')}@{snapshot['commit']}"
            archive = Path("/ghsa/archives") / f"{name}.tgz"
            entry = {"case": case["case"], "side": side, "name": name}
            work = Path(tempfile.mkdtemp())
            try:
                entry["sha256_ok"] = hashlib.sha256(archive.read_bytes()).hexdigest() == snapshot["sha256"]
                source = unpack(archive, work / "source", "src", max_unpacked_bytes=MAX_UNPACKED, max_files=MAX_FILES)
                files = list_source_files(source)
                entry["unpack"] = "ok"
                entry["files"] = len(files)
                entry["languages"] = sorted(lang for lang, ext in SOURCE_EXTENSIONS.items()
                                            if any(Path(f).suffix.lower() in ext for f in files))
                entry["source_files"] = {lang: sum(Path(f).suffix.lower() in ext for f in files)
                                         for lang, ext in SOURCE_EXTENSIONS.items()}
            except ValueError as exc:
                entry["unpack"] = "refused: " + repr(exc)[:200]
            finally:
                shutil.rmtree(work, ignore_errors=True)
            results.append(entry)
            print(entry["name"], entry.get("unpack"), entry.get("languages"), flush=True)
    Path(out_path).write_text(json.dumps(results, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
