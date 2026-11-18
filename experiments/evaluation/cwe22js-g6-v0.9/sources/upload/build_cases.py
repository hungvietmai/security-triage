"""Build the case list of one split of the upload source from its candidate advisories.

    python -I artifacts/cwe22js-eval/upload/build_cases.py development CAP
    python -I artifacts/cwe22js-eval/upload/build_cases.py evaluation CAP LOCK_FILE

Goes through the candidates of SPLIT in the fixed order of candidates.json and keeps the first CAP cases
that pass, at most one per repository. `evaluation` is refused unless LOCK_FILE exists: that split stays
sealed until the filter rule, its profile and the scoring are locked. The git and archive checks are
those of ../ghsa/build_cases.py (functions reused unchanged): `git fetch --depth 2` of the fix commit,
nothing in the repository run; the fix commit has exactly one parent; it changes at least one eligible
JavaScript/TypeScript file; both archives pass the application's limits. There is no limit on changed
lines. A case also needs a package.json outside node_modules in the post-fix archive that declares
`multer` in dependencies, devDependencies, peerDependencies or optionalDependencies (metadata only; no
other file of the archive is read here). Writes cases-SPLIT.json and build-log-SPLIT.json; the archives
go to archives/ and the git folders to repos/ next to this file.
"""

import importlib.util
import io
import json
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEPENDENCY_KEYS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")


def _ghsa_build():
    spec = importlib.util.spec_from_file_location("cwe22_ghsa_build", HERE.parent / "ghsa" / "build_cases.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.REPOS, module.ARCHIVES, module.DIFFS = HERE / "repos", HERE / "archives", HERE / "diffs"
    return module


def declares_multer(archive):
    """package.json files outside node_modules that declare multer, read from the archive."""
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


def main(split, cap, lock=None):
    if split not in ("development", "evaluation"):
        raise SystemExit("split must be development or evaluation")
    if split == "evaluation" and not (lock and Path(lock).is_file()):
        raise SystemExit("the evaluation split is sealed until the rule is locked: give the lock file")
    base = _ghsa_build()
    for folder in (base.REPOS, base.ARCHIVES, base.DIFFS):
        folder.mkdir(exist_ok=True)
    candidates = [c for c in json.loads((HERE / "candidates.json").read_bytes())["candidates"] if c["split"] == split]
    cases, log, repositories = [], [], set()
    for candidate in candidates:
        if len(cases) >= cap:
            break
        repository = candidate["repository"]
        entry = {"ghsa_id": candidate["ghsa_id"], "repository": repository, "fix_commit": candidate["fix_commit"]}
        log.append(entry)
        if repository.lower() in repositories:
            entry["skipped"] = "repository_already_has_a_case"
            continue
        repo, problem = base.fetch_repo(repository, candidate["fix_commit"])
        if problem:
            entry["skipped"] = problem
            continue
        parents = base.git(repo, "rev-list", "--parents", "-n", "1", candidate["fix_commit"]).stdout.decode().split()
        if len(parents) != 2:
            entry["skipped"] = f"parents={len(parents) - 1}"
            continue
        parent = parents[1]
        names = base.git(repo, "diff", "--no-renames", "--name-only", parent,
                         candidate["fix_commit"]).stdout.decode().split()
        files = [name for name in names if base.eligible(name)]
        if not files:
            entry["skipped"] = "no_eligible_file_changed"
            continue
        snapshots = {}
        for role, commit in (("pre", parent), ("post", candidate["fix_commit"])):
            try:
                snapshots[role] = {"commit": commit, **base.download(repository, commit)}
            except OSError as exc:
                snapshots[role] = {"commit": commit, "within_limits": False, "reason": str(exc)[:200]}
        if not all(s["within_limits"] for s in snapshots.values()):
            entry["skipped"] = "archive_outside_limits"
            entry["snapshots"] = snapshots
            continue
        manifests = declares_multer(base.ARCHIVES / snapshots["post"]["archive"])
        if not manifests:
            entry["skipped"] = "no_package_json_declares_multer"
            continue
        case = f"{repository.replace('/', '__')}@{candidate['fix_commit'][:12]}"
        repositories.add(repository.lower())
        entry["case"] = case
        cases.append({**{k: candidate[k] for k in ("ghsa_id", "cve_id", "repository", "fix_commit", "cwes", "packages",
                                                     "summary", "html_url", "order", "split")},
                      "case": case, "parent_commit": parent, "changed_files": files,
                      "multer_manifests": manifests, "snapshots": snapshots})
        print(len(cases), case, flush=True)
    (HERE / f"cases-{split}.json").write_bytes(json.dumps({"split": split, "cap": cap, "cases": cases}, indent=1).encode())
    (HERE / f"build-log-{split}.json").write_bytes(json.dumps(log, indent=1).encode())


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else None)
