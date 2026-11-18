"""Build the case list of one split of the `multer` topic source: one pinned snapshot per repository.

    python -I artifacts/cwe22js-eval/topic/build_cases.py development CAP
    python -I artifacts/cwe22js-eval/topic/build_cases.py held_out CAP LOCK_FILE

Goes through the candidates of SPLIT in the fixed order of candidates.json. Pins the default branch with
`git ls-remote https://github.com/<repo> HEAD` (no rate-limited API), downloads the application's archive of
that commit and checks it with `download` of ../ghsa/build_cases.py (unchanged: at most 50 MB, 20 000 entries,
200 MB unpacked, one top folder). A case also needs at least one JavaScript/TypeScript file and a package.json
outside node_modules that declares `multer` in dependencies, devDependencies, peerDependencies or
optionalDependencies (read from the archive; no other file is read here). Keeps the first CAP cases. `held_out`
is refused unless LOCK_FILE exists. Writes cases-SPLIT.json and build-log-SPLIT.json; archives go to archives/.
"""

import importlib.util
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEPENDENCY_KEYS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")


def declares_multer(archive):
    found = []
    with tarfile.open(fileobj=io.BytesIO(archive.read_bytes()), mode="r:gz") as bundle:
        for item in bundle:
            parts = item.name.split("/")
            if not item.isfile() or parts[-1] != "package.json" or "node_modules" in parts:
                continue
            try:
                manifest = json.loads(bundle.extractfile(item).read().decode("utf-8"))
            except (ValueError, UnicodeDecodeError, AttributeError):
                continue
            if isinstance(manifest, dict) and any(isinstance(manifest.get(k), dict) and "multer" in manifest[k]
                                                  for k in DEPENDENCY_KEYS):
                found.append(item.name)
    return found


def head_commit(repository):
    done = subprocess.run(["git", "ls-remote", f"https://github.com/{repository}.git", "HEAD"],
                          capture_output=True, timeout=120)
    line = done.stdout.decode(errors="replace").split()
    return line[0] if done.returncode == 0 and line and len(line[0]) == 40 else None


def main(split, cap, lock=None):
    if split not in ("development", "held_out"):
        raise SystemExit("split must be development or held_out")
    if split == "held_out" and not (lock and Path(lock).is_file()):
        raise SystemExit("the evaluation split is sealed until the rule is locked: give the lock file")
    spec = importlib.util.spec_from_file_location("cwe22_ghsa_build", HERE.parent / "ghsa" / "build_cases.py")
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    base.ARCHIVES = HERE / "archives"
    base.ARCHIVES.mkdir(exist_ok=True)
    candidates = [c for c in json.loads((HERE / "candidates.json").read_bytes())["candidates"] if c["split"] == split]
    cases, log = [], []
    for candidate in candidates:
        if len(cases) >= cap:
            break
        repository = candidate["repository"]
        entry = {"repository": repository}
        log.append(entry)
        commit = head_commit(repository)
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
        manifests = declares_multer(base.ARCHIVES / snapshot["archive"])
        if not manifests:
            entry["skipped"] = "no_package_json_declares_multer"
            continue
        case = f"{repository.replace('/', '__')}@{commit[:12]}"
        entry["case"] = case
        cases.append({"repository": repository, "case": case, "order": candidate["order"], "split": split,
                      "stars": candidate["stars"], "multer_manifests": manifests, "snapshots": {"head": snapshot}})
        print(len(cases), case, flush=True)
    (HERE / f"cases-{split}.json").write_bytes(json.dumps({"split": split, "cap": cap, "cases": cases}, indent=1).encode())
    (HERE / f"build-log-{split}.json").write_bytes(json.dumps(log, indent=1).encode())


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else None)
