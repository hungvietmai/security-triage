"""Inventory of the repositories with the GitHub topic `multer`. Metadata only.

    python -I artifacts/cwe22js-eval/topic/inventory.py

Reads repos/page-*.json. A candidate's language is JavaScript or TypeScript, it is not a fork and not disabled,
and neither its repository nor its name as a package is named by a dataset of the project (`project_tables` of
../ghsa/inventory.py, read unchanged) or by a candidate of the inventories ../ghsa/ (every split, the sealed
reserve included), ../upload/, ../extra/ and ../multer/. Order: sha256("cwe22-js-topic-v1:" + lower-case
owner/repo). Split: int(sha256("cwe22-js-topic-split-v1:" + lower-case owner/repo)) mod 5 is 0-1
`development`, 2-3 `held_out` (the sealed evaluation split), 4 `unused`. Writes candidates.json.
"""

import glob
import hashlib
import importlib.util
import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT_EVAL = HERE.parent
SEED = "cwe22-js-topic-v1:"
SPLIT_SEED = "cwe22-js-topic-split-v1:"
INVENTORIES = ("ghsa", "upload", "extra", "multer")


def _ghsa_inventory():
    spec = importlib.util.spec_from_file_location("cwe22_ghsa_inventory", ROOT_EVAL / "ghsa" / "inventory.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def split_of(repository):
    bucket = int(hashlib.sha256((SPLIT_SEED + repository.lower()).encode()).hexdigest(), 16) % 5
    return "development" if bucket < 2 else "held_out" if bucket < 4 else "unused"


def main():
    base = _ghsa_inventory()
    _, github, packages, pair_ids = base.project_tables()
    excluded = set()
    for name in INVENTORIES:
        excluded |= {c["repository"].lower()
                     for c in json.loads((ROOT_EVAL / name / "candidates.json").read_text(encoding="utf-8"))["candidates"]}
    listed = {}
    for page in sorted(glob.glob(str(HERE / "repos" / "page-*.json"))):
        for item in json.loads(Path(page).read_text(encoding="utf-8"))["items"]:
            listed[item["full_name"]] = item
    reasons, rejected, candidates = Counter(), [], []
    for name, item in sorted(listed.items()):
        repository = name.lower()

        def reject(reason):
            reasons[reason] += 1
            rejected.append({"repository": name, "reason": reason})

        if item.get("language") not in ("JavaScript", "TypeScript"):
            reject("language_not_javascript_or_typescript")
            continue
        if item.get("fork"):
            reject("fork")
            continue
        if item.get("disabled"):
            reject("disabled")
            continue
        if repository in excluded:
            reject("repository_in_an_earlier_inventory")
            continue
        overlap = (github.get(repository, set()) | packages.get(item["name"].lower(), set())
                   | pair_ids.get(repository.replace("/", "-"), set()))
        if overlap:
            reject("repository_or_package_in_project_datasets")
            continue
        candidates.append({
            "repository": name, "default_branch": item.get("default_branch"), "language": item.get("language"),
            "stars": item.get("stargazers_count"), "size_kb": item.get("size"), "pushed_at": item.get("pushed_at"),
            "html_url": item.get("html_url"),
            "order": hashlib.sha256((SEED + repository).encode()).hexdigest(), "split": split_of(name),
        })
    candidates.sort(key=lambda c: c["order"])
    by_split = {s: sum(c["split"] == s for c in candidates) for s in ("development", "held_out", "unused")}
    result = {"fetched_at": (HERE / "repos" / "fetched-at.txt").read_text().strip(), "listed": len(listed),
              "rejected_by_reason": dict(reasons), "by_split": by_split, "rejected": rejected,
              "candidates": candidates}
    (HERE / "candidates.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("fetched_at", "listed", "rejected_by_reason", "by_split")}))


if __name__ == "__main__":
    main()
