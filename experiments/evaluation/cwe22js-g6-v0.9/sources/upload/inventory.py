"""Inventory of npm CWE-434 advisories as a supplementary source of upload-handling code. Metadata only.

    python -I artifacts/cwe22js-eval/upload/inventory.py

Reads advisories/page-npm-*.json (GET /advisories?ecosystem=npm&cwes=434&type=reviewed). No source code
is read and no tool runs. An advisory is a candidate when, in this order:

1. it is not withdrawn;
2. its references name exactly one GitHub commit by its full 40-character ID;
3. nothing in it points at GitHub Security Lab or CodeQL;
4. its CVE and repository are not in the OSSF CVE Benchmark, its repository and packages are named by no
   dataset of the project (`project_tables` of ../ghsa/inventory.py, read unchanged), and its repository
   is not a candidate of the CWE-22 JavaScript inventory in any split (../ghsa/candidates.json:
   development, held_out and the sealed reserve).

Other CWEs of an advisory do not reject it: this source measures no detection of the advisory's own
weakness. One fix commit named by several advisories is one candidate (the first in the fixed order).
Order: sha256("cwe22-js-upload-v1:" + GHSA ID). Split by repository, fixed before any source is read:
int(sha256("cwe22-js-upload-split-v1:" + lower-case owner/repo)) mod 5 is 0-1 `development`, 2-3
`evaluation` (sealed until the rule is locked) and 4 `unused`. Writes candidates.json.
"""

import glob
import hashlib
import importlib.util
import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
GHSA = HERE.parent / "ghsa"
SEED = "cwe22-js-upload-v1:"
SPLIT_SEED = "cwe22-js-upload-split-v1:"


def _ghsa_inventory():
    spec = importlib.util.spec_from_file_location("cwe22_ghsa_inventory", GHSA / "inventory.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def split_of(repository):
    bucket = int(hashlib.sha256((SPLIT_SEED + repository.lower()).encode()).hexdigest(), 16) % 5
    return "development" if bucket < 2 else "evaluation" if bucket < 4 else "unused"


def main():
    base = _ghsa_inventory()
    ossf_records = [json.loads(Path(p).read_text(encoding="utf-8"))
                    for p in glob.glob(str(base.OSSF / "*" / "CVEs" / "*.json"))]
    assert len(ossf_records) == 223, len(ossf_records)
    ossf_cves = {r["CVE"] for r in ossf_records}
    ossf_repos = {r["repository"].lower().removeprefix("https://github.com/").removesuffix(".git")
                  for r in ossf_records}
    files, github, packages, pair_ids = base.project_tables()
    cwe22 = json.loads((GHSA / "candidates.json").read_text(encoding="utf-8"))
    cwe22_repos = {c["repository"].lower() for c in cwe22["candidates"]}

    listed = {}
    for page in sorted(glob.glob(str(HERE / "advisories" / "page-npm-*.json"))):
        for advisory in json.loads(Path(page).read_text(encoding="utf-8")):
            listed[advisory["ghsa_id"]] = advisory
    reasons, rejected, kept = Counter(), [], []
    for ghsa, advisory in sorted(listed.items()):
        def reject(reason, **extra):
            reasons[reason] += 1
            rejected.append({"ghsa_id": ghsa, "reason": reason, **extra})

        commits = {m.groups() for ref in advisory["references"] if (m := base.COMMIT.match(ref.strip()))}
        text = " ".join([advisory.get("summary") or "", advisory.get("description") or "",
                         *advisory["references"]])
        names = {v["package"]["name"].lower() for v in advisory["vulnerabilities"]}
        if advisory.get("withdrawn_at"):
            reject("withdrawn")
            continue
        if not commits:
            reject("no_full_commit_reference")
            continue
        if len(commits) > 1:
            reject("more_than_one_commit", commits=sorted("/".join(c) for c in commits))
            continue
        if base.INDEPENDENCE.search(text):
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
        if repository.lower() in cwe22_repos:
            reject("repository_in_cwe22_inventory", repository=repository)
            continue
        overlap = sorted(github.get(repository.lower(), set())
                         | set().union(*(packages.get(n.rsplit("/", 1)[-1], set()) for n in names))
                         | pair_ids.get(repository.lower().replace("/", "-"), set()))
        if overlap:
            reject("repository_or_package_in_project_datasets", repository=repository, files=overlap[:3])
            continue
        kept.append({
            "ghsa_id": ghsa, "cve_id": advisory.get("cve_id"), "repository": repository, "fix_commit": sha,
            "cwes": sorted(c["cwe_id"] for c in advisory["cwes"]), "packages": sorted(names),
            "summary": advisory.get("summary"), "published_at": advisory.get("published_at"),
            "html_url": advisory.get("html_url"),
            "order": hashlib.sha256((SEED + ghsa).encode()).hexdigest(), "split": split_of(repository),
        })
    kept.sort(key=lambda c: c["order"])
    seen, candidates, same_commit = {}, [], []
    for c in kept:
        key = (c["repository"].lower(), c["fix_commit"])
        if key in seen:
            same_commit.append({"ghsa_id": c["ghsa_id"], "same_fix_commit_as": seen[key]})
            reasons["same_fix_commit_as_earlier_candidate"] += 1
            continue
        seen[key] = c["ghsa_id"]
        candidates.append(c)
    by_split = {s: {"candidates": sum(c["split"] == s for c in candidates),
                    "repositories": len({c["repository"].lower() for c in candidates if c["split"] == s})}
                for s in ("development", "evaluation", "unused")}
    result = {"fetched_at": (HERE / "advisories" / "fetched-at.txt").read_text().strip(),
              "advisories_listed": len(listed), "rejected_by_reason": dict(reasons), "by_split": by_split,
              "project_tables_files": files, "same_fix_commit": same_commit, "rejected": rejected,
              "candidates": candidates}
    (HERE / "candidates.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("fetched_at", "advisories_listed", "rejected_by_reason", "by_split")}))


if __name__ == "__main__":
    main()
