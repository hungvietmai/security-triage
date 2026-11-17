"""Build the CWE-918 case list from the candidate advisories: fetch, diff, archive, check limits.

    python -I artifacts/cwe918-eval/ghsa/build_cases.py CAP

Goes through candidates.json in its fixed order, separately for each language, and keeps the first
CAP cases per language that pass, at most one per repository and language. The case language is the
advisory's ecosystem (pip: Python, npm: JavaScript/TypeScript); an advisory listed in both takes the
language of the files its fix changes. For each candidate: `git fetch --depth 2` of the fix commit
(nothing in the repository is run: no checkout, no hooks, no end-of-line conversion), its parent,
and `git diff --no-renames parent fix`. A case passes when:

- the fix commit has exactly one parent (the pre-patch commit);
- the fix changes at least one eligible file of the case language: Python .py; JavaScript/TypeScript
  .js .jsx .mjs .cjs .ts .tsx; not a test or build file (a path part test, tests, __tests__, spec,
  __mocks__, fixtures, dist, build, vendor; a name test_*.py, *_test.py, *.test.*, *.spec.*, *.min.js).
  Fixes that only add lines count: an SSRF fix often adds a check without changing the request;
- the eligible files change at most MAX_CHANGED lines (added plus removed), so that a reader can
  label the case from the fix;
- `git archive` of each commit, the whole repository (scope "repository"), passes the
  application's limits and checks as app.scanners.acquisition.unpack applies them: at most 50 MB,
  at most 20 000 entries (folders count), at most 200 MB unpacked, only files, folders and symlinks
  under the root folder.

Records for every snapshot the languages the application would analyze (a profile language with at
least one file of its extensions anywhere in the snapshot, as app.workflows.scans.task does).
Mechanical patch regions (secondary measure, no tool involved): on the pre-patch commit every
removed or changed line of an eligible file, each hunk widened by 3 lines on each side, a hunk that
only adds marking the 3 lines on each side of where it adds; on the fix commit every added or
changed line, widened the same way.

Writes cases.json, build-log.json, archives/<owner>__<repo>@<commit>.tgz (top folder `src/`),
diffs/<case>.diff (the eligible files, 8 lines of context).
"""

import hashlib
import json
import re
import subprocess
import sys
import tarfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
REPOS = HERE / "repos"
ARCHIVES = HERE / "archives"
DIFFS = HERE / "diffs"
EXTENSIONS = {"python": (".py",), "javascript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")}
EXCLUDED_PARTS = {"test", "tests", "__tests__", "spec", "__mocks__", "fixtures", "dist", "build", "vendor"}
MAX_CHANGED = 400
MAX_ARCHIVE = 50 * 1024 * 1024
MAX_FILES = 20_000
MAX_UNPACKED = 200 * 1024 * 1024
WIDEN = 3
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def git(repo, *args, timeout=900):
    return subprocess.run(["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false",
                           "-c", "core.eol=lf", *args], capture_output=True, timeout=timeout)


def eligible(path, language):
    parts = path.lower().split("/")
    name = parts[-1]
    if not name.endswith(EXTENSIONS[language]) or EXCLUDED_PARTS & set(parts[:-1]):
        return False
    if re.search(r"\.(test|spec)\.", name) or name.endswith(".min.js"):
        return False
    return not (language == "python" and (name.startswith("test_") or name.endswith("_test.py")))


def regions(diff_text):
    """file -> (pre-patch line ranges, fix line ranges), each hunk widened by WIDEN."""
    result, current = {}, None
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            current = None
        elif line.startswith("+++ "):
            current = line[6:] if line.startswith("+++ b/") else None
            if current:
                result.setdefault(current, ([], []))
        elif line.startswith("--- a/") and current is None:
            pass
        elif current and (m := HUNK.match(line)):
            old_start, old_count = int(m.group(1)), int(m.group(2) or 1)
            new_start, new_count = int(m.group(3)), int(m.group(4) or 1)
            old = (old_start, old_start + old_count - 1) if old_count else (old_start, old_start)
            new = (new_start, new_start + new_count - 1) if new_count else (new_start, new_start)
            result[current][0].append([max(1, old[0] - WIDEN), old[1] + WIDEN, old_count])
            result[current][1].append([max(1, new[0] - WIDEN), new[1] + WIDEN, new_count])
    return result


def archive(repo, commit, target):
    if not target.exists():
        out = git(repo, "archive", "--format=tar.gz", "--prefix=src/", commit)
        if out.returncode != 0:
            raise RuntimeError(out.stderr.decode(errors="replace")[:300])
        target.write_bytes(out.stdout)
    entries, unpacked, unsafe, languages = 0, 0, False, set()
    with tarfile.open(target, "r:gz") as bundle:
        for item in bundle:
            entries += 1
            unpacked += max(item.size, 0)
            parts = PurePosixPath(item.name).parts
            unsafe |= (not parts or parts[0] != "src" or ".." in parts or "\\" in item.name
                       or not (item.isfile() or item.isdir() or item.issym()))
            if item.isfile():
                for language, extensions in EXTENSIONS.items():
                    if item.name.lower().endswith(extensions):
                        languages.add(language)
    size = target.stat().st_size
    return {"commit": commit, "archive_bytes": size, "entries": entries, "unpacked_bytes": unpacked,
            "unsafe_entries": unsafe, "languages_present": sorted(languages),
            "within_limits": (size <= MAX_ARCHIVE and entries <= MAX_FILES and unpacked <= MAX_UNPACKED
                              and not unsafe),
            "sha256": hashlib.sha256(target.read_bytes()).hexdigest()}


def fetch(candidate):
    repository = candidate["repository"]
    repo = REPOS / repository.replace("/", "__")
    if not (repo / ".git").exists():
        repo.mkdir(parents=True, exist_ok=True)
        git(repo, "init", "-q")
    # A repository initialized by an interrupted earlier run may lack its remote.
    if git(repo, "remote", "get-url", "origin").returncode != 0:
        git(repo, "remote", "add", "origin", f"https://github.com/{repository}.git")
    if git(repo, "cat-file", "-e", candidate["fix_commit"] + "^{commit}").returncode == 0:
        if git(repo, "rev-parse", "-q", "--verify", candidate["fix_commit"] + "^").returncode == 0:
            return repo, None
    try:
        out = git(repo, "fetch", "-q", "--depth", "2", "origin", candidate["fix_commit"], timeout=1800)
    except subprocess.TimeoutExpired:
        return repo, "fetch_timeout"
    return repo, None if out.returncode == 0 else "fetch_failed: " + out.stderr.decode(errors="replace").strip()[:200]


def main(cap):
    for folder in (REPOS, ARCHIVES, DIFFS):
        folder.mkdir(exist_ok=True)
    inventory = json.loads((HERE / "candidates.json").read_text(encoding="utf-8"))
    candidates = inventory["candidates"]
    # Fetch every candidate's commit first (network only, nothing is run): repositories in
    # parallel, the candidates of one repository one after another.
    by_repo = {}
    for c in candidates:
        by_repo.setdefault(c["repository"].lower(), []).append(c)

    def fetch_all(group):
        return [(c["ghsa_id"], fetch(c)) for c in group]

    with ThreadPoolExecutor(max_workers=6) as pool:
        fetched = {ghsa: result for group in pool.map(fetch_all, by_repo.values()) for ghsa, result in group}
    cases, log = [], []
    kept = {"python": 0, "javascript": 0}
    used = set()
    for candidate in candidates:
        repository = candidate["repository"]
        entry = {"ghsa_id": candidate["ghsa_id"], "ecosystem": candidate["ecosystem"], "repository": repository,
                 "fix_commit": candidate["fix_commit"]}
        log.append(entry)
        repo, error = fetched[candidate["ghsa_id"]]
        try:
            if error:
                entry["skipped"] = error
                continue
            parents = git(repo, "rev-list", "--parents", "-n", "1", candidate["fix_commit"]).stdout.decode().split()
            if len(parents) != 2:
                entry["skipped"] = f"parents={len(parents) - 1}"
                continue
            parent = parents[1]
            rows = git(repo, "diff", "--no-renames", "--numstat", parent, candidate["fix_commit"]).stdout.decode(
                errors="replace").splitlines()
            changed_by_language = {language: {} for language in EXTENSIONS}
            for row in rows:
                added, removed, path = row.split("\t", 2)
                for language in EXTENSIONS:
                    if added != "-" and eligible(path, language):
                        changed_by_language[language][path] = int(added) + int(removed)
            language = candidate["language"]
            if language is None:
                languages = [lang for lang, files in changed_by_language.items() if files]
                language = languages[0] if len(languages) == 1 else None
                if language is None:
                    entry["skipped"] = "listed_in_both_ecosystems_and_language_not_unique"
                    continue
            entry["language"] = language
            files = changed_by_language[language]
            changed = sum(files.values())
            entry.update({"parent": parent, "eligible_files": sorted(files), "changed_lines": changed})
            if kept[language] >= cap:
                entry["skipped"] = "language_cap_reached"
                continue
            if (language, repository.lower()) in used:
                entry["skipped"] = "repository_already_used"
                continue
            if not files:
                entry["skipped"] = "no_eligible_file_in_case_language"
                continue
            if changed > MAX_CHANGED:
                entry["skipped"] = f"changed_lines={changed}>{MAX_CHANGED}"
                continue
            snapshots = {}
            for side, commit in (("pre", parent), ("post", candidate["fix_commit"])):
                snapshots[side] = archive(repo, commit, ARCHIVES / f"{repository.replace('/', '__')}@{commit}.tgz")
            entry["snapshots"] = {side: {k: s[k] for k in ("archive_bytes", "entries", "unpacked_bytes",
                                                            "within_limits")} for side, s in snapshots.items()}
            if not all(s["within_limits"] for s in snapshots.values()):
                entry["skipped"] = "over_application_limits"
                continue
            diff0 = git(repo, "diff", "-U0", "--no-renames", parent, candidate["fix_commit"], "--", *files).stdout.decode(
                errors="replace")
            name = f"{repository.replace('/', '__')}@{candidate['fix_commit'][:12]}"
            diff8 = git(repo, "diff", "-U8", "--no-renames", parent, candidate["fix_commit"], "--", *files).stdout
            (DIFFS / f"{name}.diff").write_bytes(diff8)
        except (subprocess.TimeoutExpired, RuntimeError, OSError, tarfile.TarError) as exc:
            entry["skipped"] = f"error: {exc!r}"[:200]
            continue
        used.add((language, repository.lower()))
        kept[language] += 1
        entry["kept"] = True
        cases.append({
            "case": name, **{k: v for k, v in candidate.items() if k not in ("language",)},
            "language": language, "scope": "repository",
            "pre_commit": parent, "post_commit": candidate["fix_commit"], "snapshots": snapshots,
            "eligible_files": sorted(files), "changed_lines": changed,
            "patch_regions": [{"file": path, "pre": [h[:2] for h in r[0]], "post": [h[:2] for h in r[1]]}
                              for path, r in sorted(regions(diff0).items())],
        })
        print(kept, candidate["ghsa_id"], repository, changed, flush=True)
    (HERE / "cases.json").write_text(json.dumps(cases, indent=1), encoding="utf-8")
    (HERE / "build-log.json").write_text(json.dumps(log, indent=1), encoding="utf-8")
    print("kept", kept, "examined", len(log))


if __name__ == "__main__":
    main(int(sys.argv[1]))
