"""Check the evidence rules of version 0.2 against tests/cases.py and tests/argv_cases.py.

Run where Semgrep is installed, for example inside the scan worker:

    docker compose exec -T worker python - < rules/semgrep/command-injection-evidence-v0.2/tests/check.py

Dead-branch rules, as in version 0.1: a function named refuted_* must be reported by
st-cmd-flow-none and not by st-cmd-flow-all; a function named kept_* must be reported by both.
Argv rules: in a function named constant_* every element st-argv-element reports must also be
reported by st-argv-constant-element; in a function named open_* at least one must not.
Exits 1 on any mismatch.
"""

import ast
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

PACK = Path(os.environ.get("TRIAGE_ROOT", ".")) / "rules/semgrep/command-injection-evidence-v0.2"


def functions(path):
    return [
        (node.name, node.lineno, node.end_lineno)
        for node in ast.parse(path.read_text(encoding="utf-8")).body
        if isinstance(node, ast.FunctionDef) and not node.name.startswith("_")
    ]


def scan(path):
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / path.name).write_bytes(path.read_bytes())
        # The worker's target selection (worker-controlled-v1): only node_modules/ is skipped.
        (Path(folder) / ".semgrepignore").write_text("node_modules/\n", encoding="utf-8")
        run = subprocess.run(
            ["semgrep", "scan", "--metrics=off", "--disable-version-check", "--disable-nosem",
             "--no-git-ignore", "--json", "--config", str(PACK / "evidence.yaml"), "."],
            cwd=folder, capture_output=True, text=True, encoding="utf-8", timeout=300, check=False,
        )
    if run.returncode not in (0, 1):
        sys.exit(run.stderr[-2000:])
    return json.loads(run.stdout)["results"]


failures = total = 0
cases = PACK / "tests" / "cases.py"
owners = functions(cases)
reported: dict[str, set[str]] = {}
for result in scan(cases):
    line = result["start"]["line"]
    owner = next((name for name, first, last in owners if first <= line <= last), None)
    reported.setdefault(result["check_id"].rsplit(".", 1)[-1], set()).add(owner)
for name, _, _ in owners:
    control = name in reported.get("st-cmd-flow-none", set())
    evidence = name in reported.get("st-cmd-flow-all", set())
    ok = control and (evidence != name.startswith("refuted_"))
    total += 1
    failures += not ok
    print("ok  " if ok else "FAIL", name, f"control={control} evidence={evidence}")

argv = PACK / "tests" / "argv_cases.py"
owners = functions(argv)
elements: dict[str, dict[str, set[tuple[int, int, int, int]]]] = {}
for result in scan(argv):
    line = result["start"]["line"]
    owner = next((name for name, first, last in owners if first <= line <= last), None)
    rule = result["check_id"].rsplit(".", 1)[-1]
    span = (line, result["start"]["col"], result["end"]["line"], result["end"]["col"])
    elements.setdefault(owner, {}).setdefault(rule, set()).add(span)
for name, _, _ in owners:
    found = elements.get(name, {})
    control = found.get("st-argv-element", set())
    constant = found.get("st-argv-constant-element", set())
    proven = bool(control) and control <= constant
    ok = proven == name.startswith("constant_")
    total += 1
    failures += not ok
    print("ok  " if ok else "FAIL", name, f"elements={len(control)} constant={len(control & constant)}")
print(f"{total - failures}/{total} cases as expected")
sys.exit(1 if failures else 0)
