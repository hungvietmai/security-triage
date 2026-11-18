"""Build the case list of one split of the multer source.

    python -I artifacts/cwe22js-eval/multer/build_cases.py development CAP
    python -I artifacts/cwe22js-eval/multer/build_cases.py held_out CAP LOCK_FILE

Goes through the candidates of SPLIT in the fixed order of candidates.json. For each, reads only the root
package.json of the repository at the fix commit (raw.githubusercontent.com, through curl) and goes on only
when it declares `multer` in dependencies, devDependencies, peerDependencies or optionalDependencies. Then
the git and archive checks of ../ghsa/build_cases.py (its functions, unchanged): one case per repository, a
single-parent fix commit, an eligible JavaScript/TypeScript file changed, both archives within the
application's limits. No limit on changed lines. Keeps the first CAP cases. `held_out` is refused unless
LOCK_FILE exists. Writes cases-SPLIT.json and build-log-SPLIT.json; archives to archives/, git folders to
repos/.
"""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEPENDENCY_KEYS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")


def root_manifest_declares_multer(repository, commit):
    url = f"https://raw.githubusercontent.com/{repository}/{commit}/package.json"
    done = subprocess.run(["curl", "-sS", "-f", "-L", "--max-time", "60", "-A", "security-triage-evaluation", url],
                          capture_output=True)
    if done.returncode != 0:
        return None
    try:
        manifest = json.loads(done.stdout.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return isinstance(manifest, dict) and any(isinstance(manifest.get(k), dict) and "multer" in manifest[k]
                                              for k in DEPENDENCY_KEYS)


def main(split, cap, lock=None):
    if split not in ("development", "held_out"):
        raise SystemExit("split must be development or held_out")
    if split == "held_out" and not (lock and Path(lock).is_file()):
        raise SystemExit("the evaluation split is sealed until the rule is locked: give the lock file")
    spec = importlib.util.spec_from_file_location("cwe22_ghsa_build", HERE.parent / "ghsa" / "build_cases.py")
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    base.REPOS, base.ARCHIVES, base.DIFFS = HERE / "repos", HERE / "archives", HERE / "diffs"
    for folder in (base.REPOS, base.ARCHIVES):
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
        declares = root_manifest_declares_multer(repository, candidate["fix_commit"])
        if not declares:
            entry["skipped"] = "root_package_json_unreadable" if declares is None else "root_package_json_without_multer"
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
        case = f"{repository.replace('/', '__')}@{candidate['fix_commit'][:12]}"
        repositories.add(repository.lower())
        entry["case"] = case
        cases.append({**{k: candidate[k] for k in ("ghsa_id", "cve_id", "repository", "fix_commit", "cwes", "packages",
                                                     "summary", "html_url", "order", "split")},
                      "case": case, "parent_commit": parent, "changed_files": files, "snapshots": snapshots})
        print(len(cases), case, flush=True)
    (HERE / f"cases-{split}.json").write_bytes(json.dumps({"split": split, "cap": cap, "cases": cases}, indent=1).encode())
    (HERE / f"build-log-{split}.json").write_bytes(json.dumps(log, indent=1).encode())


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else None)
