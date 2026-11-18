"""Inventory of CWE-22, CWE-23 and CWE-36 advisories for npm in the GitHub Advisory Database. Metadata only.

    python -I artifacts/cwe22js-eval/ghsa/inventory.py

Reads advisories/page-npm-*.json: GET /advisories?ecosystem=npm&cwes=22,23,36&type=reviewed, every
page (advisories/fetched-at.txt records when). No source code is read and no tool runs here. An
advisory is a candidate when, in this order:

1. it is not withdrawn;
2. none of its other CWEs is a weakness with a sink of its own (EXCLUDED_CWES: command injection, code
   injection, XSS, SQL injection, deserialization, XXE, upload, template injection, SSRF, prototype
   pollution): the fix of such an advisory may be about that other weakness;
3. its references name exactly one GitHub commit by its full 40-character ID (a /commit/SHA link or a
   /pull/N/commits/SHA link): the maintainers' fix, whose parent is the pre-patch version;
4. nothing in it points at GitHub Security Lab or CodeQL (securitylab.github.com, GHSL-, "codeql",
   "security lab" in its summary, description or references): a weakness found with CodeQL is not
   independent of CodeQL;
5. its CVE is not one of the OSSF CVE Benchmark records, its repository is not the repository of one
   of them, and neither its repository nor its package is named by a dataset of the project
   (project_tables below): the 84 development sources of the JavaScript rules, the SecBench.js
   packages, the pairs, the 40 cases of the CWE-78 held-out set H2, and every source the project
   scanned for another weakness.

Duplicates: one fix commit named by several advisories is merged here (the first advisory in the
fixed order keeps the case); several advisories of one repository are resolved by build_cases.py,
which keeps one case per repository.

Candidates are ordered by sha256("cwe22-js-ghsa-v1:" + GHSA ID), a fixed order no tool result can
influence. Each candidate's repository decides its split, fixed before any source is read:
int(sha256("cwe22-js-split-v1:" + lower-case owner/repo)) mod 5 is 0 or 1 for `development`, 2 or 3
for `held_out` and 4 for `reserve` (sealed: built, scanned and labeled by no study of this round), so
one repository is never in two splits. Writes candidates.json and project-tables.json.
"""

import glob
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OSSF = ROOT / "artifacts" / "cwe79-eval" / "ossf-download" / "tree"
SEED = "cwe22-js-ghsa-v1:"
SPLIT_SEED = "cwe22-js-split-v1:"
EXCLUDED_CWES = {
    "CWE-77", "CWE-78", "CWE-79", "CWE-80", "CWE-89", "CWE-94", "CWE-95", "CWE-98", "CWE-434",
    "CWE-502", "CWE-611", "CWE-776", "CWE-917", "CWE-918", "CWE-1321", "CWE-1336",
}
COMMIT = re.compile(r"^https://github\.com/([A-Za-z0-9-]+)/([A-Za-z0-9._-]+)/"
                    r"(?:commit|pull/\d+/commits)/([0-9a-f]{40})(?:[/?#].*)?$")
INDEPENDENCE = re.compile(r"securitylab\.github\.com|GHSL-|codeql|security lab", re.I)
LANGUAGE = {"npm": "javascript"}

# Identifier fields read in the project's JSON files, as artifacts/cwe79-eval/overlap_fields.py
# reads them.
FIELDS = {"repository", "repo", "package", "url", "coordinate", "source_coordinate", "id", "pair_id", "name"}
GITHUB = re.compile(r"github(?:\.com/|:)([A-Za-z0-9-]+)/([A-Za-z0-9._-]+?)(?:\.git)?(?:@[0-9a-f]+)?/?$", re.I)
PAIR = re.compile(r"^pyvul-(.+)-([0-9a-f]{12})$")
# Files that list advisories or candidates without the project scanning them. Every scanned set of
# the other studies stays in: a repository the project scanned for any weakness is excluded here.
# The CWE-78 held-out folder is not listed: its 40 scanned cases are a dataset, so their
# repositories are excluded here (with the other repositories its inventory names).
NOT_DATASETS = (
    "artifacts/cwe22js-eval/",
    "artifacts/cwe918-eval/ghsa/advisories/",
    "artifacts/cwe918-eval/ghsa/candidates.json",
    "artifacts/cwe918-eval/ghsa/build-log",
    "artifacts/cwe918-eval/ghsa/cases-first-build.json",
    "experiments/evaluation/cwe918-ghsa-v0.6/advisories/",
    "experiments/evaluation/cwe918-ghsa-v0.6/candidates.json",
    "experiments/evaluation/cwe918-ghsa-v0.6/build-log",
    "experiments/evaluation/cwe918-ghsa-v0.6/cases-first-build.json",
    "artifacts/cwe79-eval/semgrep-xss/ghsa/",
    "artifacts/cwe79-eval/semgrep-xss/candidates.json",
    "artifacts/cwe79-eval/semgrep-xss/build-log",
    "artifacts/cwe79-eval/semgrep-xss/cases-first-build.json",
    "artifacts/cwe79-eval/semgrep-xss/cases-second-build.json",
)


def project_tables():
    """GitHub repositories, package names and pair IDs named by the project's datasets.

    Every JSON file under experiments/ and artifacts/ is walked (not node_modules, not files over
    50 MB, not the inventories of NOT_DATASETS). This covers the frozen research pairs, the CWE-89
    sets, the OSSF cases of section 24.7 and the 60 GHSA cases of section 25 (their cases.json), the
    three OSSF CWE-918 cases of section 26.8 and the development sources.
    """
    github, packages, pair_ids = defaultdict(set), defaultdict(set), defaultdict(set)
    files = 0
    for base in (ROOT / "experiments", ROOT / "artifacts"):
        for path in base.rglob("*.json"):
            where = path.relative_to(ROOT).as_posix()
            if ("node_modules" in path.parts or where.startswith(NOT_DATASETS)
                    or path.stat().st_size > 50_000_000):
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            files += 1

            def walk(value):
                if isinstance(value, dict):
                    if isinstance(value.get("owner"), str) and isinstance(value.get("repo"), str):
                        github[f"{value['owner']}/{value['repo']}".lower()].add(where)
                    for key, item in value.items():
                        if key in FIELDS and isinstance(item, str):
                            match = GITHUB.search(item)
                            if match:
                                github[f"{match.group(1)}/{match.group(2)}".lower()].add(where)
                            elif key == "repository" and re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+", item):
                                github[item.lower()].add(where)
                            if key == "package":
                                packages[item.lower().rsplit("/", 1)[-1]].add(where)
                            pair = PAIR.match(item)
                            if pair:
                                pair_ids[pair.group(1).lower()].add(where)
                        walk(item)
                elif isinstance(value, list):
                    for item in value:
                        walk(item)

            walk(data)
    for path in (ROOT / "experiments" / "pairs").iterdir():
        pair = PAIR.match(path.stem)
        if pair:
            pair_ids[pair.group(1).lower()].add(path.relative_to(ROOT).as_posix())
    return files, github, packages, pair_ids


def split_of(repository):
    bucket = int(hashlib.sha256((SPLIT_SEED + repository.lower()).encode()).hexdigest(), 16) % 5
    return "development" if bucket < 2 else "held_out" if bucket < 4 else "reserve"


def main():
    ossf_records = [json.loads(Path(p).read_text(encoding="utf-8"))
                    for p in glob.glob(str(OSSF / "*" / "CVEs" / "*.json"))]
    assert len(ossf_records) == 223, len(ossf_records)
    ossf_cves = {r["CVE"] for r in ossf_records}
    ossf_repos = {r["repository"].lower().removeprefix("https://github.com/").removesuffix(".git")
                  for r in ossf_records}
    files, github, packages, pair_ids = project_tables()
    (HERE / "project-tables.json").write_text(json.dumps({
        "files_read": files, "github": {k: sorted(v)[:3] for k, v in sorted(github.items())},
        "packages": {k: sorted(v)[:3] for k, v in sorted(packages.items())},
        "pair_ids": {k: sorted(v)[:3] for k, v in sorted(pair_ids.items())},
        "ossf_repositories": sorted(ossf_repos)}, indent=1), encoding="utf-8")

    listed = defaultdict(list)
    for eco in ("npm",):
        for page in sorted(glob.glob(str(HERE / "advisories" / f"page-{eco}-*.json"))):
            for advisory in json.loads(Path(page).read_text(encoding="utf-8")):
                listed[advisory["ghsa_id"]].append((eco, advisory))
    per_ecosystem = {eco: Counter() for eco in LANGUAGE}
    for entries in listed.values():
        for eco, _ in entries:
            per_ecosystem[eco]["listed"] += 1
    in_both = sorted(ghsa for ghsa, entries in listed.items() if len(entries) > 1)

    reasons = {eco: Counter() for eco in LANGUAGE}
    rejected, kept = [], []
    for ghsa, entries in sorted(listed.items()):
        advisory = entries[0][1]
        ecosystems = sorted({eco for eco, _ in entries})
        eco = ecosystems[0] if len(ecosystems) == 1 else "pip+npm"

        def reject(reason, **extra):
            for e in ecosystems:
                reasons[e][reason] += 1
            rejected.append({"ghsa_id": ghsa, "ecosystems": ecosystems, "reason": reason, **extra})

        cwes = {c["cwe_id"] for c in advisory["cwes"]}
        commits = {m.groups() for ref in advisory["references"] if (m := COMMIT.match(ref.strip()))}
        text = " ".join([advisory.get("summary") or "", advisory.get("description") or "",
                         *advisory["references"]])
        names = {v["package"]["name"].lower() for v in advisory["vulnerabilities"]}
        if advisory.get("withdrawn_at"):
            reject("withdrawn")
            continue
        if cwes & EXCLUDED_CWES:
            reject("other_weakness_with_own_sink", cwes=sorted(cwes))
            continue
        if not commits:
            reject("no_full_commit_reference")
            continue
        if len(commits) > 1:
            reject("more_than_one_commit", commits=sorted("/".join(c) for c in commits))
            continue
        if INDEPENDENCE.search(text):
            reject("github_security_lab_or_codeql")
            continue
        owner, repo, sha = next(iter(commits))
        repository = f"{owner}/{repo}"
        if advisory.get("cve_id") in ossf_cves:
            reject("cve_in_ossf_benchmark")
            continue
        if repository.lower() in ossf_repos:
            reject("repository_in_ossf_benchmark", repository=repository)
            continue
        overlap = sorted(github.get(repository.lower(), set()) | set().union(*(packages.get(n.rsplit("/", 1)[-1], set()) for n in names))
                         | pair_ids.get(repository.lower().replace("/", "-"), set()))
        if overlap:
            reject("repository_or_package_in_project_datasets", repository=repository, files=overlap[:3])
            continue
        kept.append({
            "ghsa_id": ghsa, "cve_id": advisory.get("cve_id"), "ecosystem": eco,
            "language": LANGUAGE[ecosystems[0]] if len(ecosystems) == 1 else None,
            "repository": repository, "fix_commit": sha, "cwes": sorted(cwes), "packages": sorted(names),
            "summary": advisory.get("summary"), "published_at": advisory.get("published_at"),
            "html_url": advisory.get("html_url"),
            "order": hashlib.sha256((SEED + ghsa).encode()).hexdigest(),
            "split": split_of(repository),
        })
    kept.sort(key=lambda c: c["order"])
    # One fix commit named by several advisories: one candidate, the first in the fixed order.
    seen, candidates, same_commit = {}, [], []
    for c in kept:
        key = (c["repository"].lower(), c["fix_commit"])
        if key in seen:
            same_commit.append({"ghsa_id": c["ghsa_id"], "same_fix_commit_as": seen[key]})
            for e in c["ecosystem"].split("+"):
                reasons[e]["same_fix_commit_as_earlier_candidate"] += 1
            continue
        seen[key] = c["ghsa_id"]
        candidates.append(c)
    by_repo = defaultdict(list)
    for c in candidates:
        by_repo[(c["ecosystem"], c["repository"].lower())].append(c["ghsa_id"])
    summary = {}
    for eco in LANGUAGE:
        mine = [c for c in candidates if eco in c["ecosystem"].split("+")]
        repos = Counter(c["repository"].lower() for c in mine)
        summary[eco] = {
            "listed": per_ecosystem[eco]["listed"], "rejected": dict(reasons[eco]), "candidates": len(mine),
            "candidate_repositories": len(repos),
            "repositories_with_several_candidates": {r: n for r, n in repos.most_common() if n > 1},
            "by_split": {split: {"candidates": sum(1 for c in mine if c["split"] == split),
                                 "repositories": len({c["repository"].lower() for c in mine if c["split"] == split})}
                         for split in ("development", "held_out", "reserve")},
        }
    result = {"fetched_at": (HERE / "advisories" / "fetched-at.txt").read_text().strip(),
              "advisories_listed": len(listed), "ghsa_in_both_ecosystems": in_both,
              "summary": summary, "same_fix_commit": same_commit, "rejected": rejected,
              "candidates": candidates}
    (HERE / "candidates.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("fetched_at", "advisories_listed", "ghsa_in_both_ecosystems")}))
    for eco, s in summary.items():
        print(eco, json.dumps(s))
    print("same fix commit", len(same_commit), "project tables: files", files, "repos", len(github),
          "packages", len(packages), "pairs", len(pair_ids))


if __name__ == "__main__":
    main()
