"""Check the CWE-1471 parser-differential pack and rule G7 against their synthetic suites.

Run inside the worker image, from a copy of the pack, with the image's backend importable:

    docker run --rm -e PYTHONPATH=/app -e PD_PACK=/tmp/pack --entrypoint sh security-triage-worker:latest \
        -c 'cp -r /srv/triage/rules/codeql/parser-differential-js-v0.1 /tmp/pack && python /tmp/pack/tests/check.py'

To test a working tree before the image is rebuilt, mount the pack and `backend/` and point PD_PACK and
PYTHONPATH at them.

Each suite is one CodeQL database built from a copy of its folder; every `case-*` folder of a suite is a
package of its own (its own package.json), so gates and readers pair only inside a case.

- `main`: one gate and one reader per case: the shape of the Hono gate before its fix, a gate that
  normalises as the reader does, the Hono CSRF shape, a reject-gate on the exact value, constructs the
  evaluator does not model (named group, flag g, a test of something else under `||`), a response-side
  read, another header, another media type, and a TypeScript variant.
- `split`: a gate and a reader in two packages, and a reader only in a test file: no pair.

Marks: `// expect: <outcome> [classes]` on a gate's `if` line needs exactly one pair result there, with
that cross-check outcome and at least those witness classes; `// no-pair` needs none; `// reader` needs
a decision with the role `reader`. A pair result on any other line fails the check. The files are only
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

from app.triage.parser_differential import crosscheck, parse_pair

PACK = Path(os.environ.get("PD_PACK", "/srv/triage/rules/codeql/parser-differential-js-v0.1"))
PAIR = "st/cwe-1471-js/interpretation-pair"
DECISION = "st/cwe-1471-js/media-type-decision"
MARK = re.compile(r"//\s*(expect:\s*(\w+)((?:\s+[A-Z]\d)*)|no-pair|reader)\s*$")


def run(command):
    done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", check=False)
    if done.returncode != 0:
        sys.stderr.write(done.stdout + done.stderr)
        raise SystemExit(f"command failed: {' '.join(command[:4])}")
    return done


def marks_of(source: Path) -> dict[tuple[str, int], tuple[str, str, tuple[str, ...]]]:
    marks = {}
    for path in sorted(source.rglob("*")):
        if path.suffix not in (".js", ".ts"):
            continue
        rel = path.relative_to(source).as_posix()
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            found = MARK.search(line)
            if not found:
                continue
            if found.group(2):
                marks[(rel, number)] = ("expect", found.group(2), tuple(found.group(3).split()))
            else:
                marks[(rel, number)] = (found.group(1), "", ())
    return marks


def check_suite(name: str) -> list[str]:
    folder = Path(tempfile.mkdtemp())
    source = folder / "src"
    shutil.copytree(PACK / "tests" / name, source)
    database = folder / "db"
    run(["codeql", "database", "create", str(database), "--language=javascript", "--source-root", str(source),
         "--build-mode=none", "--threads=0"])
    sarif = folder / "out.sarif"
    run(["codeql", "database", "analyze", str(database), str(PACK / "queries"), "--format=sarif-latest",
         "--output", str(sarif), "--threads=0"])
    results = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]
    pairs: dict[tuple[str, int], list[dict]] = {}
    decisions: dict[tuple[str, int], str] = {}
    for result in results:
        location = result["locations"][0]["physicalLocation"]
        key = (location["artifactLocation"]["uri"], location["region"]["startLine"])
        if result["ruleId"] == PAIR:
            pairs.setdefault(key, []).append(crosscheck(parse_pair(result["message"]["text"])))
        elif result["ruleId"] == DECISION:
            decisions[key] = result["message"]["text"].split(";")[0].removeprefix("role=")
    failures = []
    marks = marks_of(source)
    for key, (kind, outcome, classes) in sorted(marks.items()):
        found = pairs.get(key, [])
        if kind == "expect":
            if len(found) != 1:
                failures.append(f"{name} {key}: {len(found)} pair results, expected 1")
            elif found[0]["outcome"] != outcome or not set(classes) <= set(found[0]["classes"]):
                failures.append(f"{name} {key}: {found[0]['outcome']} {found[0]['classes']}, "
                                f"expected {outcome} {list(classes)}")
        elif kind == "no-pair" and found:
            failures.append(f"{name} {key}: a pair result where none is expected")
        elif kind == "reader" and decisions.get(key) != "reader":
            failures.append(f"{name} {key}: role {decisions.get(key)!r}, expected 'reader'")
    for key in pairs:
        if key not in marks:
            failures.append(f"{name} {key}: a pair result on an unmarked line")
    print(f"{name}: {sum(len(v) for v in pairs.values())} pair results, {len(decisions)} decisions, "
          f"{len(marks)} marks, {len(failures)} failures")
    return failures


def main() -> None:
    failures = []
    for suite in ("main", "split"):
        failures += check_suite(suite)
    for failure in failures:
        print("FAIL", failure)
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()
