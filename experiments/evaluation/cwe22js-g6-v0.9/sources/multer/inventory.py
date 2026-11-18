"""Inventory of the third supplementary development source (npm applications using multer).

    python -I artifacts/cwe22js-eval/multer/inventory.py

Reads advisories/page-npm-*.json here (every npm advisory, any CWE). No source code is read.
A candidate is not withdrawn, names exactly one full GitHub commit, does not point at GitHub Security Lab or
CodeQL, is outside the OSSF CVE Benchmark, and its repository and packages are named by no dataset of the
project (`project_tables` of ../ghsa/inventory.py), by no candidate of the CWE-22 inventory (any split), of the
upload source or of the extra source. One fix commit is one candidate. Order:
sha256("cwe22-js-multer-v1:" + GHSA ID). Split by repository: int(sha256("cwe22-js-multer-split-v1:" +
lower-case owner/repo)) mod 5 is 0-1 `development`, 2-3 `held_out` (the sealed evaluation split), 4 `unused`.
Writes candidates.json.
"""

import glob
import hashlib
import importlib.util
import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
GHSA = HERE.parent / "ghsa"
UPLOAD = HERE.parent / "upload"
SEED = "cwe22-js-multer-v1:"
SPLIT_SEED = "cwe22-js-multer-split-v1:"
EXTRA = HERE.parent / "extra"


def _ghsa_inventory():
    spec = importlib.util.spec_from_file_location("cwe22_ghsa_inventory", GHSA / "inventory.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def split_of(repository):
    bucket = int(hashlib.sha256((SPLIT_SEED + repository.lower()).encode()).hexdigest(), 16) % 5
    return "development" if bucket < 2 else "held_out" if bucket < 4 else "unused"


def main():
    base = _ghsa_inventory()
    ossf_records = [json.loads(Path(p).read_text(encoding="utf-8"))
                    for p in glob.glob(str(base.OSSF / "*" / "CVEs" / "*.json"))]
    assert len(ossf_records) == 223, len(ossf_records)
    ossf_cves = {r["CVE"] for r in ossf_records}
    ossf_repos = {r["repository"].lower().removeprefix("https://github.com/").removesuffix(".git")
                  for r in ossf_records}
    _, github, packages, pair_ids = base.project_tables()
    cwe22 = json.loads((GHSA / "candidates.json").read_text(encoding="utf-8"))
    excluded_repos = {c["repository"].lower() for c in cwe22["candidates"]}
    for other in (UPLOAD, EXTRA):
        excluded_repos |= {c["repository"].lower()
                           for c in json.loads((other / "candidates.json").read_text(encoding="utf-8"))["candidates"]}

    listed = {}
    for page in sorted(glob.glob(str(HERE / "advisories" / "page-npm-*.json"))):
        for advisory in json.loads(Path(page).read_text(encoding="utf-8")):
            listed[advisory["ghsa_id"]] = ("all", advisory)
    reasons, rejected, kept = Counter(), [], []
    for ghsa, (source, advisory) in sorted(listed.items()):
        def reject(reason, **extra):
            reasons[reason] += 1
            rejected.append({"ghsa_id": ghsa, "source": source, "reason": reason, **extra})

        cwes = {c["cwe_id"] for c in advisory["cwes"]}
        commits = {m.groups() for ref in advisory["references"] if (m := base.COMMIT.match(ref.strip()))}
        text = " ".join([advisory.get("summary") or "", advisory.get("description") or "", *advisory["references"]])
        names = {v["package"]["name"].lower() for v in advisory["vulnerabilities"]}
        if advisory.get("withdrawn_at"):
            reject("withdrawn")
            continue
        if not commits:
            reject("no_full_commit_reference")
            continue
        if len(commits) > 1:
            reject("more_than_one_commit")
            continue
        if base.INDEPENDENCE.search(text):
            reject("github_security_lab_or_codeql")
            continue
        owner, repo, sha = next(iter(commits))
        repository = f"{owner}/{repo}"
        if advisory.get("cve_id") in ossf_cves or repository.lower() in ossf_repos:
            reject("ossf_benchmark")
            continue
        if repository.lower() in excluded_repos:
            reject("repository_in_cwe22_upload_or_extra_inventory", repository=repository)
            continue
        overlap = sorted(github.get(repository.lower(), set())
                         | set().union(*(packages.get(n.rsplit("/", 1)[-1], set()) for n in names))
                         | pair_ids.get(repository.lower().replace("/", "-"), set()))
        if overlap:
            reject("repository_or_package_in_project_datasets", repository=repository, files=overlap[:3])
            continue
        kept.append({
            "ghsa_id": ghsa, "source": source, "cve_id": advisory.get("cve_id"), "repository": repository,
            "fix_commit": sha, "cwes": sorted(cwes), "packages": sorted(names), "summary": advisory.get("summary"),
            "published_at": advisory.get("published_at"), "html_url": advisory.get("html_url"),
            "order": hashlib.sha256((SEED + ghsa).encode()).hexdigest(), "split": split_of(repository),
        })
    kept.sort(key=lambda c: c["order"])
    seen, candidates = {}, []
    for c in kept:
        key = (c["repository"].lower(), c["fix_commit"])
        if key in seen:
            reasons["same_fix_commit_as_earlier_candidate"] += 1
            continue
        seen[key] = c["ghsa_id"]
        candidates.append(c)
    by_split = {s: {"candidates": sum(c["split"] == s for c in candidates),
                    "repositories": len({c["repository"].lower() for c in candidates if c["split"] == s})}
                for s in ("development", "held_out", "unused")}
    result = {"fetched_at": (HERE / "advisories" / "fetched-at.txt").read_text().strip(),
              "advisories_listed": len(listed), "rejected_by_reason": dict(reasons), "by_split": by_split,
              "rejected": rejected, "candidates": candidates}
    (HERE / "candidates.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("fetched_at", "advisories_listed", "rejected_by_reason", "by_split")}))


if __name__ == "__main__":
    main()
