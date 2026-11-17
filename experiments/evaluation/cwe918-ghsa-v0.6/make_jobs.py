"""Job lists for the CWE-918 GHSA measurement: four containers, fixed assignment. No tool runs.

    python -I artifacts/cwe918-eval/ghsa/make_jobs.py

Case i of cases.json (its fixed order) goes to container i mod 4; both commits of a case go to the
same container, pre-patch first. Each container starts with one warm-up job, the rehearsal pre-patch
snapshot (development data) with both languages, so that the first scored job does not pay for
compiling the queries; the warm-up is never scored. A snapshot's languages are the case language
first, then every other profile language present in it (cases.json, checked by preflight.json).
Writes jobs-0.json .. jobs-3.json with the paths the containers see (/ghsa/...).
"""

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONTAINERS = 4


def main():
    cases = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    rehearsal = {j["name"]: j for j in json.loads((HERE / "rehearsal" / "jobs.json").read_text(encoding="utf-8"))}
    lists = [[{**rehearsal["rehearsal-pre"], "name": f"warmup-{k}", "warmup": True}] for k in range(CONTAINERS)]
    for i, case in enumerate(cases):
        for side in ("pre", "post"):
            snapshot = case["snapshots"][side]
            name = f"{case['repository'].replace('/', '__')}@{snapshot['commit']}"
            others = [lang for lang in snapshot["languages_present"] if lang != case["language"]]
            lists[i % CONTAINERS].append({
                "name": name, "case": case["case"], "side": side,
                "archive": f"/ghsa/archives/{name}.tgz", "sha256": snapshot["sha256"],
                "languages": [case["language"], *others],
            })
    for k, jobs in enumerate(lists):
        (HERE / f"jobs-{k}.json").write_text(json.dumps(jobs, indent=1), encoding="utf-8")
        print(k, len(jobs), "jobs")


if __name__ == "__main__":
    main()
