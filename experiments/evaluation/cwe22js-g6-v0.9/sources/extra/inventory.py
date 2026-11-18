"""Inventory of the second supplementary development source for the CWE-22 JavaScript filter rule.

    python -I artifacts/cwe22js-eval/extra/inventory.py

Source A: advisories of ../ghsa/advisories/ (already fetched for the CWE-22 inventory) that
../ghsa/inventory.py rejected only as `other_weakness_with_own_sink`. Source B: advisories/page-npm-*.json
here (path-traversal variant CWEs), minus any that carries CWE-22, CWE-23 or CWE-36. No source code is read.
A candidate is not withdrawn, names exactly one full GitHub commit, does not point at GitHub Security Lab or
CodeQL, is outside the OSSF CVE Benchmark, and its repository and packages are named by no dataset of the
project (`project_tables` of ../ghsa/inventory.py), by no candidate of the CWE-22 inventory (any split) and by
no candidate of the upload source (../upload/candidates.json). One fix commit is one candidate. Order:
sha256("cwe22-js-extra-v1:" + GHSA ID). Split by repository: int(sha256("cwe22-js-extra-split-v1:" +
lower-case owner/repo)) mod 5 is 0-2 `development`, 3-4 `held_out` (the sealed evaluation split).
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
SEED = "cwe22-js-extra-v1:"
SPLIT_SEED = "cwe22-js-extra-split-v1:"
COVERED = {"CWE-22", "CWE-23", "CWE-36"}


def _ghsa_inventory():
    spec = importlib.util.spec_from_file_location("cwe22_ghsa_inventory", GHSA / "inventory.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def split_of(repository):
    bucket = int(hashlib.sha256((SPLIT_SEED + repository.lower()).encode()).hexdigest(), 16) % 5
    return "development" if bucket < 3 else "held_out"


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
    excluded_repos |= {c["repository"].lower()
                       for c in json.loads((UPLOAD / "candidates.json").read_text(encoding="utf-8"))["candidates"]}
    source_a_ids = {r["ghsa_id"] for r in cwe22["rejected"] if r["reason"] == "other_weakness_with_own_sink"}

    listed = {}
    for page in sorted(glob.glob(str(GHSA / "advisories" / "page-npm-*.json"))):
        for advisory in json.loads(Path(page).read_text(encoding="utf-8")):
            if advisory["ghsa_id"] in source_a_ids:
                listed[advisory["ghsa_id"]] = ("A", advisory)
    for page in sorted(glob.glob(str(HERE / "advisories" / "page-npm-*.json"))):
        for advisory in json.loads(Path(page).read_text(encoding="utf-8")):
            if advisory["ghsa_id"] not in listed:
                listed[advisory["ghsa_id"]] = ("B", advisory)
    reasons, rejected, kept = Counter(), [], []
    for ghsa, (source, advisory) in sorted(listed.items()):
        def reject(reason, **extra):
            reasons[reason] += 1
            rejected.append({"ghsa_id": ghsa, "source": source, "reason": reason, **extra})

        cwes = {c["cwe_id"] for c in advisory["cwes"]}
        commits = {m.groups() for ref in advisory["references"] if (m := base.COMMIT.match(ref.strip()))}
        text = " ".join([advisory.get("summary") or "", advisory.get("description") or "", *advisory["references"]])
        names = {v["package"]["name"].lower() for v in advisory["vulnerabilities"]}
        if source == "B" and cwes & COVERED:
            reject("already_in_cwe22_query")
            continue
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
            reject("repository_in_cwe22_or_upload_inventory", repository=repository)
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
                for s in ("development", "held_out")}
    result = {"fetched_at": (HERE / "advisories" / "fetched-at.txt").read_text().strip(),
              "advisories_listed": len(listed), "rejected_by_reason": dict(reasons), "by_split": by_split,
              "rejected": rejected, "candidates": candidates}
    (HERE / "candidates.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("fetched_at", "advisories_listed", "rejected_by_reason", "by_split")}))


if __name__ == "__main__":
    main()
