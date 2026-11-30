"""Check this pack against its synthetic cases: the MCP query by its marks, the two copies by compiling.

Run inside the worker image (CodeQL 2.27.1 with the bundle's packs), from a copy of the pack:

    docker run --rm --network none --entrypoint sh security-triage-worker:latest -c \
        'cp -r /srv/triage/rules/codeql/command-injection-mcp-js-v0.1 /tmp/pack && python3 /tmp/pack/tests/check.py /tmp/pack'

The cases (tests/js) are synthetic, written for this pack; they are only extracted, never run.
Marks at the end of a line: `expect: mcp` needs at least one result of queries/McpCommandInjection.ql starting
on that line; `no-alert` needs none; a result of that query on an unmarked line also fails the check. The two
byte copies of the standard queries run in the same analysis, so a pack that does not compile them fails here;
what they report is not checked. Exit status 1 on failure.
"""

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

MARK = re.compile(r"//\s*(expect: mcp|no-alert)\s*$")
MCP_RULE = "st/cwe-78-js/mcp-command-injection"
QUERIES = ("CommandInjection.ql", "UnsafeShellCommandConstruction.ql", "McpCommandInjection.ql")


def main(pack):
    pack = Path(pack)
    cases = pack / "tests" / "js"
    marks = {}
    for path in sorted(cases.rglob("*")):
        if path.is_file():
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                match = MARK.search(line)
                if match:
                    marks[(path.relative_to(cases).as_posix(), number)] = match.group(1)
    work = Path(tempfile.mkdtemp())
    source = work / "src"
    shutil.copytree(cases, source)
    database = work / "db"
    subprocess.run(["codeql", "database", "create", str(database), "--language=javascript", "--source-root",
                    str(source), "--build-mode=none", "--threads=1", "--ram=2048"], check=True,
                   capture_output=True, text=True)
    sarif = work / "out.sarif"
    subprocess.run(["codeql", "database", "analyze", str(database),
                    *(str(pack / "queries" / name) for name in QUERIES),
                    "--format=sarif-latest", "--output", str(sarif), "--threads=1", "--ram=2048"], check=True,
                   capture_output=True, text=True)
    results = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]
    by_rule = {}
    for result in results:
        by_rule[result["ruleId"]] = by_rule.get(result["ruleId"], 0) + 1
    found = {}
    for result in results:
        if result["ruleId"] != MCP_RULE:
            continue
        location = result["locations"][0]["physicalLocation"]
        key = (location["artifactLocation"]["uri"], location["region"]["startLine"])
        found[key] = found.get(key, 0) + 1
    failures = []
    for key, mark in sorted(marks.items()):
        if mark == "expect: mcp" and key not in found:
            failures.append(f"missing result at {key[0]}:{key[1]}")
        if mark == "no-alert" and key in found:
            failures.append(f"unexpected result at {key[0]}:{key[1]}")
    for key in sorted(found):
        if key not in marks:
            failures.append(f"result on an unmarked line {key[0]}:{key[1]}")
    shutil.rmtree(work, ignore_errors=True)
    print(f"results by rule {dict(sorted(by_rule.items()))}; MCP query: {sum(found.values())} results, "
          f"{sum(m == 'expect: mcp' for m in marks.values())} expected lines, "
          f"{sum(m == 'no-alert' for m in marks.values())} silent marks")
    for failure in failures:
        print("FAIL", failure)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
