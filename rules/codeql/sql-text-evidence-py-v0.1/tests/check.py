"""Check the SQL text evidence pack against its synthetic cases.

Run inside the worker image (CodeQL 2.27.1 with the bundle's packs), from a copy of the pack:

    docker run --rm -v "$PWD/rules/codeql/sql-text-evidence-py-v0.1:/srv/pack-src:ro" --entrypoint sh \
        security-triage-worker:latest -c 'cp -r /srv/pack-src /tmp/pack && python /tmp/pack/tests/check.py /tmp/pack'

The cases (tests/py) are synthetic, written for this pack; they are only extracted, never run. A mark at the
end of a line names what must be reported for the text-building expression that starts on that line: `proven`
by both queries, `kept` by the control query only. A result of either query on an unmarked line fails the
check. With a second argument, the regions of both queries are also written there as JSON (for comparing them
with the regions the Python proof names). Exit status 1 on failure.
"""

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

MARK = re.compile(r"#\s*(proven|kept)\s*$")
CONTROL = "st/cwe-89-py/sql-text-examined"
EVIDENCE = "st/cwe-89-py/sql-text-not-data"


def run(command):
    done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", check=False)
    if done.returncode != 0:
        sys.stderr.write(done.stdout + done.stderr)
        raise SystemExit(f"command failed: {' '.join(command[:4])}")


def main(pack, regions_out=None):
    pack = Path(pack)
    cases = pack / "tests" / "py"
    marks = {}
    for path in sorted(cases.rglob("*.py")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            match = MARK.search(line)
            if match:
                marks[(path.relative_to(cases).as_posix(), number)] = match.group(1)
    work = Path(tempfile.mkdtemp())
    source = work / "src"
    shutil.copytree(cases, source)
    database = work / "db"
    run(["codeql", "database", "create", str(database), "--language=python", "--source-root", str(source),
         "--build-mode=none", "--threads=1", "--ram=2048"])
    sarif = work / "out.sarif"
    run(["codeql", "database", "analyze", str(database), str(pack / "queries" / "SqlTextExamined.ql"),
         str(pack / "queries" / "SqlTextNotData.ql"), "--format=sarif-latest", "--output", str(sarif),
         "--threads=1", "--ram=2048"])
    found = {CONTROL: set(), EVIDENCE: set()}
    regions = []
    for result in json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]:
        location = result["locations"][0]["physicalLocation"]
        region = location["region"]
        found[result["ruleId"]].add((location["artifactLocation"]["uri"], region["startLine"]))
        regions.append({"rule": result["ruleId"], "path": location["artifactLocation"]["uri"],
                        "region": [region["startLine"], region.get("startColumn", 1),
                                   region.get("endLine", region["startLine"]), region.get("endColumn")]})
    failures = []
    for key, mark in sorted(marks.items()):
        if key not in found[CONTROL]:
            failures.append(f"control query silent at {key[0]}:{key[1]} ({mark})")
        if mark == "proven" and key not in found[EVIDENCE]:
            failures.append(f"not proven at {key[0]}:{key[1]}")
        if mark == "kept" and key in found[EVIDENCE]:
            failures.append(f"wrongly proven at {key[0]}:{key[1]}")
    for rule, keys in found.items():
        for key in sorted(keys - set(marks)):
            failures.append(f"{rule} reports an unmarked line {key[0]}:{key[1]}")
    if regions_out:
        Path(regions_out).write_text(json.dumps(regions, indent=1) + "\n", encoding="utf-8")
    shutil.rmtree(work, ignore_errors=True)
    print(f"{len(found[CONTROL])} examined, {len(found[EVIDENCE])} proven; marks: "
          f"{sum(m == 'proven' for m in marks.values())} proven, {sum(m == 'kept' for m in marks.values())} kept")
    for failure in failures:
        print("FAIL", failure)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
