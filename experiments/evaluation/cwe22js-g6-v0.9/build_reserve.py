"""Build the cases of the sealed CWE-22 reserve split, after the G6 lock. Same case rules as ../ghsa/build_cases.py.

    python -I artifacts/cwe22js-eval/rule/build_reserve.py LOCK-G6.json

Refused unless the lock file exists and names this script. Goes through the `reserve` candidates of
../ghsa/candidates.json in their fixed order with the functions of ../ghsa/build_cases.py, unchanged: one case
per repository; the fix commit has exactly one parent; the fix changes an eligible JavaScript/TypeScript file;
at most 400 changed lines; both archives within the application's limits. No cap: every reserve repository
that passes is a case. Writes reserve/cases-reserve.json and reserve/build-log-reserve.json; git folders,
archives and diffs go under reserve/.
"""

import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "reserve"


def main(lock):
    record = json.loads(Path(lock).read_text(encoding="utf-8"))
    if not any(name.endswith("build_reserve.py") for name in record.get("files", {})):
        raise SystemExit("the lock does not name build_reserve.py")
    spec = importlib.util.spec_from_file_location("cwe22_ghsa_build", HERE.parent / "ghsa" / "build_cases.py")
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    base.REPOS, base.ARCHIVES, base.DIFFS = OUT / "repos", OUT / "archives", OUT / "diffs"
    for folder in (base.REPOS, base.ARCHIVES, base.DIFFS):
        folder.mkdir(parents=True, exist_ok=True)
    candidates = [c for c in json.loads((HERE.parent / "ghsa" / "candidates.json").read_bytes())["candidates"]
                  if c["split"] == "reserve"]
    cases, log, repositories = [], [], set()
    for candidate in candidates:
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
        stat = base.git(repo, "diff", "--no-renames", "--numstat", parent, candidate["fix_commit"], "--",
                        *files).stdout.decode()
        changed = sum(int(a) + int(b) for a, b, *_ in (line.split("\t") for line in stat.splitlines())
                      if a.isdigit() and b.isdigit())
        if changed > base.MAX_CHANGED:
            entry["skipped"] = f"changed_lines={changed}>{base.MAX_CHANGED}"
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
                      "case": case, "parent_commit": parent, "changed_files": files, "changed_lines": changed,
                      "snapshots": snapshots})
        print(len(cases), case, flush=True)
    (OUT / "cases-reserve.json").write_bytes(json.dumps({"split": "reserve", "cases": cases}, indent=1).encode())
    (OUT / "build-log-reserve.json").write_bytes(json.dumps(log, indent=1).encode())


if __name__ == "__main__":
    main(sys.argv[1])
