"""Rerun rule of PROTOCOL-GHSA-SSRF.md (section 6): jobs hit by an infrastructure fault, once.

    python -I artifacts/cwe918-eval/ghsa/rerun_infrastructure.py

Run only after the four containers have exited (docker ps shows none). A job qualifies when its
result.json is missing (its container stopped before writing it) or records an
`infrastructure_error`. Tool outcomes (`failed`, `partial`, timeouts, `preparation_error`) never
qualify. Each qualifying job's output is moved to runs-initial/<name>/ (kept, never deleted), and
the job is written to jobs-rerun.json, with a warm-up first. A job already rerun once (present in
runs-initial/) is not rerun again: it stays as it is and is reported. Then start one container:

    docker run -d --name cwe918-ghsa-rerun --entrypoint python -e PYTHONPATH=/app \
      -v "$(pwd -W)/artifacts/cwe918-eval/ghsa:/ghsa:ro" \
      -v "$(pwd -W)/artifacts/cwe918-eval/ghsa/runs:/out" \
      sha256:272b8a94b39275dff0ce2cb0725a02382ef6d5ecdb74675352704fd6e9f65ae1 \
      /ghsa/ghsa_runner.py /ghsa/jobs-rerun.json /out

Appends what it did to reruns.json.
"""

import json
import shutil
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS, INITIAL = HERE / "runs", HERE / "runs-initial"


def main():
    jobs = [job for k in range(4) for job in json.loads((HERE / f"jobs-{k}.json").read_text(encoding="utf-8"))]
    rerun, kept_as_is = [], []
    for job in jobs:
        if job.get("warmup"):
            continue
        result = RUNS / job["name"] / "result.json"
        reason = ("missing_result" if not result.exists() else
                  "infrastructure_error" if "infrastructure_error" in json.loads(result.read_text(encoding="utf-8"))
                  else None)
        if reason is None:
            continue
        if (INITIAL / job["name"]).exists():
            kept_as_is.append({"name": job["name"], "reason": reason})
            continue
        INITIAL.mkdir(exist_ok=True)
        if (RUNS / job["name"]).exists():
            shutil.move(str(RUNS / job["name"]), str(INITIAL / job["name"]))
        rerun.append({**job, "rerun_reason": reason})
    warmup = next(job for job in jobs if job.get("warmup"))
    (HERE / "jobs-rerun.json").write_text(json.dumps([{**warmup, "name": "warmup-rerun"}, *rerun], indent=1),
                                          encoding="utf-8")
    log = json.loads((HERE / "reruns.json").read_text(encoding="utf-8")) if (HERE / "reruns.json").exists() else []
    log.append({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "rerun": [{"name": j["name"], "reason": j["rerun_reason"]} for j in rerun],
                "not_rerun_again": kept_as_is})
    (HERE / "reruns.json").write_text(json.dumps(log, indent=1), encoding="utf-8")
    print("rerun", len(rerun), "not rerun again", len(kept_as_is))


if __name__ == "__main__":
    main()
