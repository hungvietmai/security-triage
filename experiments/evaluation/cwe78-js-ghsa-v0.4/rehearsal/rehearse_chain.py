"""Rehearse the held-out chain on development data before the freeze (NodeGoat, unlabeled).

    python -I artifacts/cwe78-js-eval/rehearsal/rehearse_chain.py

Copies the held-out scripts into rehearsal/work/, writes a one-case cases.json whose pre and post
snapshots are both OWASP/NodeGoat@c5cb68a7 (the development source of the multi-family work),
pins the archive with build_cases.download(), scans both snapshots through the running application
with run_scans.py, runs diagnose.py and locate_spans.py in the worker image, and scores with a
synthetic sites.json and no labels. Nothing here touches the held-out set.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GHSA = HERE.parent / "ghsa"
WORK = HERE / "work"
ROOT = HERE.parents[2]
REPO, COMMIT = "OWASP/NodeGoat", "c5cb68a7084e4ae7dcc60e6a98768720a81841e8"
SCRIPTS = ["build_cases.py", "run_scans.py", "diagnose.py", "locate_spans.py", "score.py"]


def load(name):
    spec = importlib.util.spec_from_file_location(name, WORK / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(*args, **kwargs):
    print("$", " ".join(map(str, args))[:200], flush=True)
    return subprocess.run(args, check=True, **kwargs)


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    for name in SCRIPTS:
        shutil.copy(GHSA / name, WORK / name)
    # The rehearsal's scans go to a project of their own, never to the held-out one.
    runner = WORK / "run_scans.py"
    text = runner.read_text(encoding="utf-8")
    assert text.count('PROJECT_NAME = "Danh gia CWE-78 JS giu lai"') == 1
    runner.write_text(text.replace('PROJECT_NAME = "Danh gia CWE-78 JS giu lai"',
                                   'PROJECT_NAME = "Dien tap CWE-78 JS (du lieu phat trien)"'), encoding="utf-8")
    build = load("build_cases")
    (WORK / "archives").mkdir(exist_ok=True)
    snapshot = build.download(REPO, COMMIT)
    assert snapshot["within_limits"], snapshot
    case = {"case": "rehearsal__NodeGoat", "repository": REPO, "fix_commit": COMMIT, "parent_commit": COMMIT,
            "snapshots": {"pre": {"commit": COMMIT, **snapshot}, "post": {"commit": COMMIT, **snapshot}}}
    (WORK / "cases.json").write_text(json.dumps({"cap": 1, "cases": [case]}, indent=1), encoding="utf-8")
    profile = ROOT / "profiles" / "command-injection-v0.4" / "profile.json"
    import hashlib
    (WORK / "FREEZE.json").write_text(json.dumps({"profile_manifest": {
        "profiles/command-injection-v0.4/profile.json": hashlib.sha256(profile.read_bytes()).hexdigest()}}), encoding="utf-8")
    (WORK / "sites.json").write_text(json.dumps({"cases": [{"case": case["case"], "case_label": "labeled",
        "weakness_kind": "shell_command", "sites": [{"file": "app/routes/contributions.js", "pre_line": 1,
        "post_line": None, "post": "không còn lời gọi"}]}]}, ensure_ascii=False), encoding="utf-8")
    run(sys.executable, "-X", "utf8", "-I", str(WORK / "run_scans.py"), "command-injection-v0.4")
    env = {**os.environ, "MSYS_NO_PATHCONV": "1"}
    for script in ("diagnose.py", "locate_spans.py"):
        run("docker", "run", "--rm", "-v", f"{ROOT}:/repo:ro", "-v", f"{WORK}:/work", "--entrypoint", "python",
            "security-triage-worker:latest", f"/work/{script}", env=env)
    run(sys.executable, "-X", "utf8", "-I", str(WORK / "score.py"), "--json", str(WORK / "score.json"))
    score = json.loads((WORK / "score.json").read_text(encoding="utf-8"))
    diagnostics = json.loads((WORK / "diagnostics.json").read_text(encoding="utf-8"))
    print(json.dumps({"scans": score["scans"], "units_pre": score["primary_pre_completed"]["units"],
                      "integration": score["integration_rule"], "steps": score["step_seconds"],
                      "diagnostics": {k: {kk: (len(vv) if isinstance(vv, list) else vv) for kk, vv in v.items()}
                                      for k, v in diagnostics["snapshots"].items()},
                      "spans": len(json.loads((WORK / "spans.json").read_text(encoding="utf-8")))}, indent=1,
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
