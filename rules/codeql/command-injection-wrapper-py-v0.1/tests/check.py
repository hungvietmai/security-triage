"""Check this pack against its synthetic cases (tests/python); they are only extracted, never run.

Run inside the worker image (CodeQL 2.27.1 with the bundle's packs), without network, from a copy:

    docker run --rm --network none \
        -v "<repo>/rules/codeql/command-injection-wrapper-py-v0.1:/pack:ro" \
        --entrypoint bash security-triage-worker:latest -c \
        'cp -r /pack /tmp/pack && cd /tmp/pack/tests && python3 -m unittest -q test_check \
         && python3 /tmp/pack/tests/check.py /tmp/pack'

Before scanning, the two byte copies of the standard queries must have the SHA-256 that
profiles/command-injection-v0.9/python.json pins; any other bytes fail the check. The three
queries run in one analysis, so a pack that does not compile fails here; what the two standard
queries report is counted, not checked.

Marks at the end of a line: `expect: wrapper; function=F; sinks=S1,S2` needs exactly one result
of queries/WrapperCallSite.ql on that line whose message names F and every S exactly; `no-alert`
needs none; a result on an unmarked line also fails. Exit status 1 on any difference.

--check-fixtures only parses the cases and lists the expected (file, line) pairs. It does not
run CodeQL or check the hashes.
"""

import argparse
import ast
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import unquote, urljoin, urlsplit


RULE = "st/cwe-78-py/wrapper-call-site"
STANDARD_HASHES = {
    "CommandInjection.ql": "aaa9684ea22778f9bd8e032dc825adb7cf48f01203174c6e0b014b9d9ba1922c",
    "UnsafeShellCommandConstruction.ql": "d3e2a5c45764fe819fcf051d111f9cc1e6f02e2080b7e3ea98d06afcd0ead7fb",
}
QUERIES = (*STANDARD_HASHES, "WrapperCallSite.ql")
MARK = re.compile(
    r"#\s*(?:no-alert|expect: wrapper; function=([\w.]+); sinks=([\w.,]+))\s*$"
)
# CodeQL messages name qualified targets and callees; fixture names may omit qualification.
# Compare whole identifier components, so run_process cannot satisfy run, nor mysystem system.
CALL_NAMES = re.compile(r"([\w.]+)(?:\([^)]*\))?\s*->\s*([\w.]+)")


def matches_name(actual, expected):
    return actual == expected if "." in expected else actual.rsplit(".", 1)[-1] == expected


@dataclass(frozen=True)
class Expectation:
    alert: bool
    function: str = ""
    sinks: tuple[str, ...] = ()


def read_expectations(cases):
    """Parse (do not import) fixtures; require every marker to be a call's line."""
    marks = {}
    for path in sorted(cases.rglob("*.py")):
        content = path.read_text(encoding="utf-8")
        tree = ast.parse(content, filename=str(path))
        calls = {node.lineno for node in ast.walk(tree) if isinstance(node, ast.Call)}
        for line_number, line in enumerate(content.splitlines(), 1):
            match = MARK.search(line)
            if match:
                if line_number not in calls:
                    raise ValueError(f"marker without a call: {path.name}:{line_number}")
                function, sinks = match.groups()
                marks[(path.relative_to(cases).as_posix(), line_number)] = Expectation(
                    bool(function), function or "", tuple(sinks.split(",")) if sinks else ()
                )
            elif "# expect:" in line or "# no-alert" in line:
                raise ValueError(f"invalid marker: {path.name}:{line_number}")
    if not any(mark.alert for mark in marks.values()):
        raise ValueError("no expected results: refusing an empty regression check")
    if not any(not mark.alert for mark in marks.values()):
        raise ValueError("no negative cases")
    return marks


def verify_standard_queries(pack):
    """The two standard queries must be the pinned bytes of python-queries 1.8.11 (CodeQL 2.27.1)."""
    for name, expected in STANDARD_HASHES.items():
        path = pack / "queries" / name
        actual = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "missing"
        if actual != expected:
            raise ValueError(f"{name}: hash mismatch, expected {expected}, found {actual}")
        print(f"Pinned bytes OK: {name} {actual}", flush=True)


def location_key(location, run, source):
    physical = location["physicalLocation"]
    artifact = physical["artifactLocation"]
    uri = artifact["uri"]
    if "uriBaseId" in artifact:
        base = run.get("originalUriBaseIds", {}).get(artifact["uriBaseId"], {}).get("uri")
        if base:
            uri = urljoin(base, uri)
    parsed = urlsplit(uri)
    if parsed.scheme and parsed.scheme != "file":
        raise ValueError(f"unexpected source URI: {uri}")
    path = unquote(parsed.path).replace("\\", "/")
    if parsed.scheme == "file" or path.startswith("/"):
        # Linux worker paths. Also support file:///D:/... during parser checks on Windows.
        if re.match(r"^/[A-Za-z]:/", path):
            path = path[1:]
        path = Path(path).resolve().relative_to(source.resolve()).as_posix()
    else:
        path = PurePosixPath(path).as_posix()
        if ".." in PurePosixPath(path).parts:
            raise ValueError(f"source URI escapes fixture root: {uri}")
    return path, physical["region"]["startLine"]


def compare_results(document, marks, source):
    """Check the entire wrapper result multiset, including names in its messages."""
    runs = document.get("runs", [])
    if not runs:
        raise ValueError("SARIF contains no runs")
    expected = Counter({key: 1 for key, mark in marks.items() if mark.alert})
    found = Counter()
    counts = Counter()
    failures = []
    for run in runs:
        for invocation in run.get("invocations", []):
            if invocation.get("executionSuccessful") is False:
                failures.append("SARIF invocation failed")
            for notice in invocation.get("toolExecutionNotifications", []):
                if notice.get("level") == "error":
                    failures.append(f"SARIF tool error: {notice.get('message', {})}")
        for result in run.get("results", []):
            rule = result.get("ruleId")
            if rule is None and "ruleIndex" in result:
                rule = run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"]
            counts[rule or "<missing rule id>"] += 1
            if rule != RULE:
                continue
            locations = result.get("locations", [])
            if len(locations) != 1:
                failures.append(f"wrapper result has {len(locations)} primary locations")
                continue
            key = location_key(locations[0], run, source)
            found[key] += 1
            mark = marks.get(key)
            if mark and mark.alert:
                message = result.get("message", {}).get("text", "")
                calls = CALL_NAMES.findall(message)
                sinks = [sink for function, sink in calls if matches_name(function, mark.function)]
                if not sinks:
                    failures.append(
                        f"{key[0]}:{key[1]}: message omits function {mark.function!r}: {message!r}"
                    )
                for token in mark.sinks:
                    if not any(matches_name(sink, token) for sink in sinks):
                        failures.append(f"{key[0]}:{key[1]}: message omits {token!r}: {message!r}")
    for key in sorted(expected.keys() | found.keys()):
        if expected[key] != found[key]:
            failures.append(
                f"{key[0]}:{key[1]}: expected {expected[key]} result(s), found {found[key]}"
            )
    return failures, counts, sum(found.values())


def run_command(command):
    print("+ " + " ".join(map(str, command)), flush=True)
    # Inherit stderr/stdout so extraction/compilation errors are never swallowed.
    subprocess.run(command, check=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pack", nargs="?", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--check-fixtures", action="store_true", help="parse fixtures only; do not run CodeQL")
    args = parser.parse_args(argv)
    pack = args.pack.resolve()
    cases = pack / "tests" / "python"
    marks = read_expectations(cases)
    expected = sorted(key for key, mark in marks.items() if mark.alert)
    print(f"Expected {len(expected)} wrapper results; {len(marks) - len(expected)} negative marks", flush=True)
    if args.check_fixtures:
        for path, line in expected:
            print(f"{path}:{line}")
        print("Fixture syntax/annotations OK; CodeQL and standard-query hashes NOT checked.")
        return 0

    verify_standard_queries(pack)
    version = json.loads(subprocess.check_output(["codeql", "version", "--format=json"], text=True))
    if version.get("version") != "2.27.1":
        raise ValueError(f"expected CodeQL 2.27.1, got {version.get('version')}")
    with tempfile.TemporaryDirectory(prefix="wrapper-py-") as temporary:
        work = Path(temporary)
        source = work / "src"
        shutil.copytree(cases, source)
        database = work / "db"
        run_command([
            "codeql", "database", "create", str(database), "--language=python",
            "--source-root", str(source), "--build-mode=none", "--threads=1", "--ram=2048",
        ])
        sarif = work / "out.sarif"
        run_command([
            "codeql", "database", "analyze", str(database),
            *(str(pack / "queries" / name) for name in QUERIES),
            "--format=sarif-latest", "--output", str(sarif), "--threads=1", "--ram=2048",
        ])
        failures, counts, found = compare_results(
            json.loads(sarif.read_text(encoding="utf-8")), marks, source
        )
    print(f"Results by rule: {dict(sorted(counts.items()))}; wrapper results: {found}")
    for failure in failures:
        print("FAIL", failure)
    return 1 if failures else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        sys.exit(1)
