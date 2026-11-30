"""Check the rule pack command-injection-js-v0.1 against its synthetic cases with the pinned Semgrep.

Run inside the worker image, from the repository copy at /srv/triage or from a read-only mount:

    docker compose exec -T worker python - < rules/semgrep/command-injection-js-v0.1/tests/check.py
    docker run --rm --network none -v <repository>:/repo:ro <worker image> \
        python /repo/rules/semgrep/command-injection-js-v0.1/tests/check.py /repo

A line of tests/cases.js ending in "// report <rule>" must be reported by exactly that rule, a line
ending in "// quiet" by none. The cases are copied to a temporary folder and only parsed.
"""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else "/srv/triage")
PACK = ROOT / "rules" / "semgrep" / "command-injection-js-v0.1"
RULES = ("promisified-exec.yaml", "spawn-shell-variable.yaml", "spawn-cmd-shell.yaml", "execfile-shell.yaml")


def main():
    folder = Path(tempfile.mkdtemp())
    shutil.copy(PACK / "tests" / "cases.js", folder / "cases.js")
    command = ["semgrep", "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check"]
    for name in RULES:
        shutil.copy(PACK / name, folder / name)
        command += ["--config", name]
    done = subprocess.run([*command, "cases.js"], cwd=folder, capture_output=True, text=True,
                          encoding="utf-8", check=False)
    output = json.loads(done.stdout)
    reported: dict[int, set[str]] = {}
    for result in output["results"]:
        reported.setdefault(result["start"]["line"], set()).add(result["check_id"].rsplit(".", 1)[-1])
    wrong, total = [], 0
    for number, line in enumerate((folder / "cases.js").read_text(encoding="utf-8").splitlines(), 1):
        text = line.rstrip()
        if text.endswith("// quiet"):
            expected = set()
        elif "// report " in text:
            expected = {text.rsplit("// report ", 1)[1].strip()}
        else:
            continue
        total += 1
        if reported.get(number, set()) != expected:
            wrong.append((number, sorted(expected), sorted(reported.get(number, set()))))
    errors = [e.get("message", "")[:160] for e in output.get("errors", [])]
    print(f"{total - len(wrong)}/{total} cases as expected; wrong (line, expected, reported): {wrong}; "
          f"semgrep errors: {errors}")
    return 1 if wrong or errors else 0


if __name__ == "__main__":
    sys.exit(main())
