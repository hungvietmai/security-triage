"""Check the CWE-78 JavaScript evidence pack against its synthetic test cases.

Run inside the worker image from the repository copy at /srv/triage:

    docker compose exec -T worker python - \
        < rules/codeql/command-injection-evidence-js-v0.1/tests/check.py

Each suite is one CodeQL database built from a copy of its files:

- `main`: cases.js, cases.mjs and typescript-cases.ts (a .ts file named like a .js file would make CodeQL skip the .js file as its compiled output), the forms the pack proves and their near misses;
- `adversarial`: adversarial.js, code built to make the pack prove a command input can reach;
- `adversarial-2`: adversarial-2.js, a second round of such code;
- `ordinary`: ordinary.js and ordinary-eval.js, code that touches built-ins without replacing
  anything the proof relies on, and a direct eval of a literal, which affects only its own file;
- `scopes`: adversarial-scopes.js, a direct eval and a with statement: an eval can replace any
  built-in and a with changes what names mean, so nothing in that database is proven;
- `builtins`: adversarial-builtins.js, code that replaces a built-in, after which nothing in the
  database may be proven.

A call marked `// proven` must be reported by the evidence query, one marked `// kept` must not,
and the control query must report every marked call and nothing else. The diagnostic query
diagnostics/guard_trips.ql must report every line marked `// trips` and no other line. The cases are only
extracted by CodeQL; they are never executed.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACK = Path(os.environ.get("EVIDENCE_PACK", "/srv/triage/rules/codeql/command-injection-evidence-js-v0.1"))
CONTROL = "st/cwe-78-js/shell-call"
EVIDENCE = "st/cwe-78-js/constant-or-numeric"
GUARD = "st/cwe-78-js/guard-trip"
SUITES = {
    "main": ("cases.js", "cases.mjs", "typescript-cases.ts"),
    "adversarial": ("adversarial.js",),
    "adversarial-2": ("adversarial-2.js",),
    "ordinary": ("ordinary.js", "ordinary-eval.js"),
    "scopes": ("adversarial-scopes.js",),
    "builtins": ("adversarial-builtins.js",),
}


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
    marks, trips = {}, set()
    for file in files:
        shutil.copy(PACK / "tests" / file, source / file)
        for number, line in enumerate((source / file).read_text(encoding="utf-8").splitlines(), 1):
            match = re.search(r"// (proven|kept|trips)\s*$", line)
            if match and match.group(1) == "trips":
                trips.add((file, number))
            elif match:
                marks[(file, number)] = match.group(1)
    database = folder / "db"
    run(["codeql", "database", "create", str(database), "--language=javascript", "--source-root",
         str(source), "--build-mode=none", "--threads", "1", "--ram=2048"], folder)
    sarif = folder / "evidence.sarif"
    run(["codeql", "database", "analyze", str(database),
         str(PACK / "queries" / "shell_command_calls.ql"),
         str(PACK / "queries" / "constant_or_numeric_command.ql"),
         str(PACK / "diagnostics" / "guard_trips.ql"),
         "--format=sarif-latest", "--output", str(sarif), "--threads", "1", "--ram=2048"], folder)
    reported = {CONTROL: set(), EVIDENCE: set(), GUARD: set()}
    for result in json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]:
        location = result["locations"][0]["physicalLocation"]
        key = (location["artifactLocation"]["uri"], location["region"]["startLine"])
        reported.setdefault(result["ruleId"], set()).add(key)
    wrong = []
    for key, expected in sorted(marks.items()):
        if key not in reported[CONTROL]:
            wrong.append(f"{key[0]}:{key[1]} not reported by the control query")
        if (key in reported[EVIDENCE]) != (expected == "proven"):
            wrong.append(f"{key[0]}:{key[1]} expected {expected}")
    for rule in (CONTROL, EVIDENCE):
        for key in sorted(reported[rule] - set(marks)):
            wrong.append(f"{key[0]}:{key[1]} reported by {rule} but not marked")
    for key in sorted(trips - reported[GUARD]):
        wrong.append(f"{key[0]}:{key[1]} marked trips but the guard did not report it")
    for key in sorted(reported[GUARD] - trips):
        wrong.append(f"{key[0]}:{key[1]} reported by the guard but not marked trips")
    proven = sum(1 for value in marks.values() if value == "proven")
    print(f"{name}: {len(marks)} marked calls ({proven} proven, {len(marks) - proven} kept), "
          f"{len(trips)} guard trips; {len(wrong)} problem(s)")
    for line in wrong:
        print("  " + line)
    return len(wrong)


def main():
    problems = sum(check_suite(name, files) for name, files in SUITES.items())
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
