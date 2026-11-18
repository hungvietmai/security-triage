"""Deviation T1 of the `multer` topic source: build cases with a text prefilter on the archive.

    python -I artifacts/cwe22js-eval/topic/build_cases_t1.py development CAP
    python -I artifacts/cwe22js-eval/topic/build_cases_t1.py held_out CAP LOCK_FILE

As build_cases.py (functions reused unchanged), and a case also needs one JavaScript/TypeScript file outside
node_modules (not a test, dist, build or vendor file, by the rule of ../ghsa/build_cases.py `eligible`) whose
text both reads `.path` of `req.file` or `req.files` (USES) and imports `fs` (FS). No other file is read and
nothing is run. Candidates already listed in build-log-SPLIT.json are skipped with their earlier outcome
recorded, so the cases built before T1 stay what they were. Writes cases-SPLIT-t1.json and
build-log-SPLIT-t1.json.
"""

import importlib.util
import io
import json
import re
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
USES = re.compile(
    r"\breq(?:uest)?\.files?\b[^;\n]{0,80}\.path\b"
    r"|\{[^}]{0,60}\bpath\b[^}]{0,60}\}\s*=\s*req(?:uest)?\.files?\b"
)
FS = re.compile(r"require\(\s*['\"](?:node:)?fs(?:/promises)?['\"]\s*\)|from\s+['\"](?:node:)?fs(?:/promises)?['\"]")


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def matching_files(archive, eligible):
    found = []
    with tarfile.open(fileobj=io.BytesIO(archive.read_bytes()), mode="r:gz") as bundle:
        for item in bundle:
            relative = item.name.split("/", 1)[1] if "/" in item.name else item.name
            if not item.isfile() or "node_modules" in item.name.split("/") or not eligible(relative):
                continue
            text = bundle.extractfile(item).read().decode("utf-8", errors="replace")
            if USES.search(text) and FS.search(text):
                found.append(relative)
    return found


def main(split, cap, lock=None):
    if split not in ("development", "held_out"):
        raise SystemExit("split must be development or held_out")
    if split == "held_out" and not (lock and Path(lock).is_file()):
        raise SystemExit("the evaluation split is sealed until the rule is locked: give the lock file")
    build = _load(HERE / "build_cases.py", "topic_build")
    base = _load(HERE.parent / "ghsa" / "build_cases.py", "cwe22_ghsa_build")
    base.ARCHIVES = HERE / "archives"
    base.ARCHIVES.mkdir(exist_ok=True)
    earlier_log = HERE / f"build-log-{split}.json"
    earlier = {e["repository"]: e for e in json.loads(earlier_log.read_bytes())} if earlier_log.exists() else {}
    candidates = [c for c in json.loads((HERE / "candidates.json").read_bytes())["candidates"] if c["split"] == split]
    cases, log = [], []
    for candidate in candidates:
        if len(cases) >= cap:
            break
        repository = candidate["repository"]
        if repository in earlier:
            log.append({**earlier[repository], "before_t1": True})
            continue
        entry = {"repository": repository}
        log.append(entry)
        commit = build.head_commit(repository)
        if commit is None:
            entry["skipped"] = "head_not_resolved"
            continue
        entry["commit"] = commit
        try:
            snapshot = {"commit": commit, **base.download(repository, commit)}
        except OSError as exc:
            entry["skipped"] = f"download_failed: {str(exc)[:150]}"
            continue
        if not snapshot["within_limits"]:
            entry["skipped"] = "archive_outside_limits"
            continue
        if not snapshot.get("javascript_files"):
            entry["skipped"] = "no_javascript_file"
            continue
        archive = base.ARCHIVES / snapshot["archive"]
        manifests = build.declares_multer(archive)
        if not manifests:
            entry["skipped"] = "no_package_json_declares_multer"
            continue
        files = matching_files(archive, base.eligible)
        if not files:
            entry["skipped"] = "no_file_reads_an_upload_path_with_fs"
            continue
        case = f"{repository.replace('/', '__')}@{commit[:12]}"
        entry["case"] = case
        cases.append({"repository": repository, "case": case, "order": candidate["order"], "split": split,
                      "stars": candidate["stars"], "multer_manifests": manifests, "upload_path_files": files,
                      "snapshots": {"head": snapshot}})
        print(len(cases), case, files[:3], flush=True)
    (HERE / f"cases-{split}-t1.json").write_bytes(json.dumps({"split": split, "cap": cap, "cases": cases},
                                                             indent=1).encode())
    (HERE / f"build-log-{split}-t1.json").write_bytes(json.dumps(log, indent=1).encode())


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else None)
