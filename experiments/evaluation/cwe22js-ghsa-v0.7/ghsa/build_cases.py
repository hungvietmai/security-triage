"""Build the CWE-22 JavaScript/TypeScript case list of one split from the candidate advisories.

    python -I artifacts/cwe22js-eval/ghsa/build_cases.py SPLIT CAP

Goes through the candidates of SPLIT (development or held_out; never reserve) in the fixed order of
candidates.json and keeps the first CAP cases that pass, at most one per repository. For each candidate: `git fetch --depth 2` of the fix commit (nothing in the
repository is run: no checkout, no hooks, no end-of-line conversion), its parent, and
`git diff --no-renames parent fix`. A case passes when:

- the fix commit has exactly one parent (the pre-patch commit);
- the fix changes at least one eligible JavaScript/TypeScript file (.js .jsx .mjs .cjs .ts .tsx; not
  under test, tests, __tests__, spec, __mocks__, fixtures, dist, build or vendor; not *.test.*,
  *.spec.* or *.min.js);
- the eligible files change at most MAX_CHANGED lines (added plus removed), so that a reader can
  label the case from the fix;
- the archive the application downloads for each commit (codeload.github.com/<owner>/<repo>/tar.gz/
  <commit>, as app.scanners.sources.fetch_github) passes the application's limits as
  app.scanners.acquisition.unpack applies them: at most 50 MB, at most 20 000 entries, at most
  200 MB unpacked, one top folder `<repo>-<commit>`, only files, folders and symlinks under it.

The SHA-256 of both downloaded archives is recorded: a scan whose snapshot has another hash is not
scored. Writes cases-SPLIT.json, build-log-SPLIT.json and diffs/<case>.diff (the eligible files, 8
lines of context). The archives themselves are kept under archives/.
"""

import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
REPOS = HERE / "repos"
ARCHIVES = HERE / "archives"
DIFFS = HERE / "diffs"
EXTENSIONS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
EXCLUDED_PARTS = {"test", "tests", "__tests__", "spec", "__mocks__", "fixtures", "dist", "build", "vendor"}
MAX_CHANGED = 400
MAX_ARCHIVE = 50 * 1024 * 1024
MAX_FILES = 20_000
MAX_UNPACKED = 200 * 1024 * 1024


def git(repo, *args, timeout=900):
    return subprocess.run(["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false",
                           "-c", "core.eol=lf", *args], capture_output=True, timeout=timeout)


def eligible(path):
    parts = path.lower().split("/")
    name = parts[-1]
    if not name.endswith(EXTENSIONS) or EXCLUDED_PARTS & set(parts[:-1]):
        return False
    return not (re.search(r"\.(test|spec)\.", name) or name.endswith(".min.js"))


def fetch_repo(repository, fix):
    repo = REPOS / repository.replace("/", "__")
    if not (repo / ".git").exists():
        repo.mkdir(parents=True, exist_ok=True)
        git(repo, "init", "-q")
    if git(repo, "remote", "get-url", "origin").returncode != 0:
        git(repo, "remote", "add", "origin", f"https://github.com/{repository}.git")
    if git(repo, "cat-file", "-e", fix + "^{commit}").returncode == 0 and \
            git(repo, "rev-parse", "-q", "--verify", fix + "^").returncode == 0:
        return repo, None
    try:
        out = git(repo, "fetch", "-q", "--depth", "2", "origin", fix, timeout=1800)
    except subprocess.TimeoutExpired:
        return repo, "fetch_timeout"
    return repo, None if out.returncode == 0 else "fetch_failed: " + out.stderr.decode(errors="replace").strip()[:200]


def download(repository, commit):
    """The application's archive of one commit, checked as unpack() checks it."""
    owner, name = repository.split("/")
    target = ARCHIVES / f"{owner}__{name}@{commit}.tgz"
    if not target.is_file():
        url = f"https://codeload.github.com/{owner}/{name}/tar.gz/{commit}"
        # curl, not urllib: Python's certificate store on the machine used cannot verify GitHub.
        partial = target.with_suffix(".part")
        done = subprocess.run(["curl", "-sS", "-f", "-L", "--max-time", "600", "--max-filesize", str(MAX_ARCHIVE),
                               "-A", "security-triage-evaluation", "-o", str(partial), url], capture_output=True)
        if done.returncode == 63:
            partial.unlink(missing_ok=True)
            return {"within_limits": False, "reason": "archive over 50 MB"}
        if done.returncode != 0:
            partial.unlink(missing_ok=True)
            raise OSError(f"curl exit {done.returncode}: {done.stderr.decode(errors='replace')[:200]}")
        partial.replace(target)
    data = target.read_bytes()
    entries, unpacked, problems = 0, 0, []
    root = f"{name}-{commit}"
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as bundle:
        for item in bundle:
            entries += 1
            unpacked += max(item.size, 0)
            path = PurePosixPath(item.name)
            if path.is_absolute() or ".." in path.parts or not path.parts or path.parts[0] != root:
                problems.append(f"entry outside {root}: {item.name[:80]}")
            elif not (item.isfile() or item.isdir() or item.issym()):
                problems.append(f"unsupported entry: {item.name[:80]}")
    within = entries <= MAX_FILES and unpacked <= MAX_UNPACKED and not problems
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as bundle:
        js_files = sum(1 for item in bundle if item.isfile() and item.name.lower().endswith(EXTENSIONS))
    return {"within_limits": within, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
            "entries": entries, "unpacked": unpacked, "problems": problems[:3], "javascript_files": js_files,
            "archive": target.name}


def main(split, cap):
    if split not in ("development", "held_out"):
        raise SystemExit("split must be development or held_out; the reserve is sealed")
    for folder in (REPOS, ARCHIVES, DIFFS):
        folder.mkdir(exist_ok=True)
    candidates = [c for c in json.loads((HERE / "candidates.json").read_bytes())["candidates"]
                  if c["split"] == split]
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
        repo, problem = fetch_repo(repository, candidate["fix_commit"])
        if problem:
            entry["skipped"] = problem
            continue
        parents = git(repo, "rev-list", "--parents", "-n", "1", candidate["fix_commit"]).stdout.decode().split()
        if len(parents) != 2:
            entry["skipped"] = f"parents={len(parents) - 1}"
            continue
        parent = parents[1]
        names = git(repo, "diff", "--no-renames", "--name-only", parent, candidate["fix_commit"]).stdout.decode().split()
        files = [name for name in names if eligible(name)]
        if not files:
            entry["skipped"] = "no_eligible_file_changed"
            continue
        stat = git(repo, "diff", "--no-renames", "--numstat", parent, candidate["fix_commit"], "--", *files).stdout.decode()
        changed = sum(int(a) + int(b) for a, b, *_ in (line.split("\t") for line in stat.splitlines()) if a.isdigit() and b.isdigit())
        if changed > MAX_CHANGED:
            entry["skipped"] = f"changed_lines={changed}>{MAX_CHANGED}"
            continue
        snapshots = {}
        for role, commit in (("pre", parent), ("post", candidate["fix_commit"])):
            try:
                snapshots[role] = {"commit": commit, **download(repository, commit)}
            except OSError as exc:
                snapshots[role] = {"commit": commit, "within_limits": False, "reason": str(exc)[:200]}
        if not all(s["within_limits"] for s in snapshots.values()):
            entry["skipped"] = "archive_outside_limits"
            entry["snapshots"] = snapshots
            continue
        case = f"{repository.replace('/', '__')}@{candidate['fix_commit'][:12]}"
        diff = git(repo, "diff", "--no-renames", "-U8", parent, candidate["fix_commit"], "--", *files).stdout
        (DIFFS / f"{case}.diff").write_bytes(diff)
        repositories.add(repository.lower())
        entry["case"] = case
        cases.append({**{k: candidate[k] for k in ("ghsa_id", "cve_id", "repository", "fix_commit", "cwes", "packages",
                                                     "summary", "html_url", "order", "split")},
                      "case": case, "parent_commit": parent, "changed_files": files, "changed_lines": changed,
                      "snapshots": snapshots})
        print(len(cases), case, flush=True)
    (HERE / f"cases-{split}.json").write_bytes(json.dumps({"split": split, "cap": cap, "cases": cases}, indent=1).encode())
    (HERE / f"build-log-{split}.json").write_bytes(json.dumps(log, indent=1).encode())


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]))
