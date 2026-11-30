"""Check four queries against synthetic source; never execute tests/py.

Run offline in the worker image, mounting only this development pack read-only:

    docker run --rm --network none --pull never -v "$PWD/rules/codeql/sql-text-evidence-py-v0.2:/srv/pack-src:ro" --entrypoint sh \
        security-triage-worker:latest -c 'cp -r /srv/pack-src /tmp/pack && PATH=/opt/codeql:$PATH python /tmp/pack/tests/check.py /tmp/pack'

Marks are independent per query pair: proven/kept mark the text expression's
starting line; call-proven/call-kept mark the execution call's starting line.
Both marks may appear in one comment. A result on an unmarked line fails.
An optional second argument writes the four queries' regions as JSON.
"""

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

MARK = re.compile(r"(?<![\w-])(call-proven|call-kept|proven|kept)(?![\w-])")
CONTROL = "st/cwe-89-py/sql-text-examined"
EVIDENCE = "st/cwe-89-py/sql-text-not-data"
CALL_CONTROL = "st/cwe-89-py/sql-call-examined"
CALL_EVIDENCE = "st/cwe-89-py/sql-call-not-data"
PAIRS = ((CONTROL, EVIDENCE, "proven", "kept"),
         (CALL_CONTROL, CALL_EVIDENCE, "call-proven", "call-kept"))
QUERIES = ("SqlTextExamined", "SqlTextNotData", "SqlCallExamined", "SqlCallNotData")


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
            # Only trailing mark comments; explanatory prose is not a mark.
            comment = line.rsplit("#", 1)[-1] if "#" in line else ""
            tokens = comment.strip().split()
            if tokens and all(MARK.fullmatch(token) for token in tokens):
                marks[(path.relative_to(cases).as_posix(), number)] = set(tokens)
    work = Path(tempfile.mkdtemp())
    try:
        source = work / "src"
        shutil.copytree(cases, source)
        database = work / "db"
        run(["codeql", "database", "create", str(database), "--language=python", "--source-root", str(source),
             "--build-mode=none", "--threads=1", "--ram=2048"])
        sarif = work / "out.sarif"
        run(["codeql", "database", "analyze", str(database),
             *(str(pack / "queries" / f"{query}.ql") for query in QUERIES),
             "--format=sarif-latest", "--output", str(sarif), "--threads=1", "--ram=2048"])
        found = {rule: set() for pair in PAIRS for rule in pair[:2]}
        regions = []
        for sarif_run in json.loads(sarif.read_text(encoding="utf-8"))["runs"]:
            for result in sarif_run.get("results", []):
                location = result["locations"][0]["physicalLocation"]
                region = location["region"]
                uri = location["artifactLocation"]["uri"]
                found[result["ruleId"]].add((uri, region["startLine"]))
                regions.append({"rule": result["ruleId"], "path": uri,
                                "region": [region["startLine"], region.get("startColumn", 1),
                                           region.get("endLine", region["startLine"]), region.get("endColumn")]})
        failures = []
        for control, evidence, yes, no in PAIRS:
            expected = {key: tokens & {yes, no} for key, tokens in marks.items() if tokens & {yes, no}}
            for key, tokens in sorted(expected.items()):
                if len(tokens) != 1:
                    failures.append(f"conflicting marks at {key[0]}:{key[1]}")
                if key not in found[control]:
                    failures.append(f"{control} silent at {key[0]}:{key[1]}")
                if yes in tokens and key not in found[evidence]:
                    failures.append(f"{evidence} not proven at {key[0]}:{key[1]}")
                if no in tokens and key in found[evidence]:
                    failures.append(f"{evidence} wrongly proven at {key[0]}:{key[1]}")
            for rule in (control, evidence):
                for key in sorted(found[rule] - set(expected)):
                    failures.append(f"{rule} reports an unmarked line {key[0]}:{key[1]}")
            print(f"{control}: {len(found[control])} examined, {len(found[evidence])} proven; marks: "
                  f"{sum(yes in tokens for tokens in expected.values())} {yes}, "
                  f"{sum(no in tokens for tokens in expected.values())} {no}")
        if regions_out:
            Path(regions_out).write_text(json.dumps(regions, indent=1) + "\n", encoding="utf-8")
        for failure in failures:
            print("FAIL", failure)
        return 1 if failures else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
