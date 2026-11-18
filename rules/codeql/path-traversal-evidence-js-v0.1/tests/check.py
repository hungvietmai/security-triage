"""Check the CWE-22 JavaScript evidence pack against its synthetic test cases.

Run inside the worker image, from a copy of the pack:

    docker run --rm -v "$PWD/rules/codeql/path-traversal-evidence-js-v0.1:/srv/pack-src:ro" \
        -e EVIDENCE_PACK=/tmp/pack --entrypoint sh security-triage-worker:latest \
        -c 'cp -r /srv/pack-src /tmp/pack && python /tmp/pack/tests/check.py'

Each suite is one CodeQL database built from a copy of its files, because the multer conditions hold
for a whole database:

- `main`: app.js and ts-app.ts with main.package.json (multer ^2.0.2), the forms the pack proves and their
  near misses under proven configurations;
- `control`: ctl-safe.js, the sinks of the adversarial suites under a proven configuration;
- one suite per adv-*.js file: the same sinks, with one defect in the configuration or around it
  (a destination or file name from the request, a client name with nothing else, a separator, the
  preservePath option, another upload middleware, a write to req.file or to an upload's location, a
  second instance the pack cannot read, a callback handed elsewhere, a replaced path function,
  options that are not a literal, a raw client name under a multer version whose busboy keeps a backslash
  (adv-old-multer, adv-lts-caret, each with its own `<suite>.package.json`). Nothing there may be proven.

A line marked `// proven` must be reported by both queries, one marked `// kept` by the control query
only, and neither query may report an unmarked line. The cases are only extracted by CodeQL; they are
never executed.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACK = Path(os.environ.get("EVIDENCE_PACK", "/srv/triage/rules/codeql/path-traversal-evidence-js-v0.1"))
CONTROL = "st/cwe-22-js/reported-path"
EVIDENCE = "st/cwe-22-js/server-chosen-path"
SUITES = {"main": ("app.js", "ts-app.ts", "main.package.json"), "control": ("ctl-safe.js",)}
SUITES.update({
    path.stem: (path.name, *([f"{path.stem}.package.json"] if (path.parent / f"{path.stem}.package.json").exists() else []))
    for path in sorted((PACK / "tests").glob("adv-*.js"))
})


def run(command, cwd):
    done = subprocess.run(command, cwd=cwd, capture_output=True, text=True, encoding="utf-8", check=False)
    if done.returncode != 0:
        sys.stderr.write(done.stdout + done.stderr)
        raise SystemExit(f"command failed: {' '.join(command[:4])}")
    return done


def check_suite(name, files):
    folder = Path(tempfile.mkdtemp())
    source = folder / "src"
    source.mkdir()
    marks = {}
    for file in files:
        # `<suite>.package.json` is the suite's package.json: it says which multer version is declared.
        target = "package.json" if file.endswith(".package.json") else file
        shutil.copy(PACK / "tests" / file, source / target)
        if target == "package.json":
            continue
        for number, line in enumerate((source / file).read_text(encoding="utf-8").splitlines(), 1):
            match = re.search(r"// (proven|kept)\s*$", line)
            if match:
                marks[(file, number)] = match.group(1)
    database = folder / "db"
    run(["codeql", "database", "create", str(database), "--language=javascript", "--source-root",
         str(source), "--build-mode=none", "--threads", "1", "--ram=2048"], folder)
    sarif = folder / "evidence.sarif"
    run(["codeql", "database", "analyze", str(database),
         str(PACK / "queries" / "path_injection_sinks.ql"),
         str(PACK / "queries" / "server_chosen_path.ql"),
         "--format=sarif-latest", "--output", str(sarif), "--threads", "1", "--ram=2048"], folder)
    reported = {CONTROL: [], EVIDENCE: []}
    for result in json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]:
        location = result["locations"][0]["physicalLocation"]
        reported.setdefault(result["ruleId"], []).append(
            (location["artifactLocation"]["uri"], location["region"]["startLine"]))
    wrong = []
    for key, expected in sorted(marks.items()):
        if reported[CONTROL].count(key) != 1:
            wrong.append(f"{key[0]}:{key[1]} reported {reported[CONTROL].count(key)} time(s) by the control query")
        if (key in reported[EVIDENCE]) != (expected == "proven"):
            wrong.append(f"{key[0]}:{key[1]} expected {expected}")
    for rule in (CONTROL, EVIDENCE):
        for key in sorted(set(reported[rule]) - set(marks)):
            wrong.append(f"{key[0]}:{key[1]} reported by {rule} but not marked")
    proven = sum(1 for value in marks.values() if value == "proven")
    print(f"{name}: {len(marks)} marked paths ({proven} proven, {len(marks) - proven} kept); "
          f"{len(wrong)} problem(s)", flush=True)
    for line in wrong:
        print("  " + line)
    shutil.rmtree(folder, ignore_errors=True)
    return len(wrong)


def main():
    only = set(filter(None, os.environ.get("SUITES", "").split(",")))
    problems = sum(check_suite(name, files) for name, files in SUITES.items() if not only or name in only)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
