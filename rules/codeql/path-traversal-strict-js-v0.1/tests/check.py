"""Synthetic cases of the strict prefix variant, run inside the worker image (never executes the cases).

    docker run --rm -v <repo>/rules/codeql/path-traversal-strict-js-v0.1:/pack --entrypoint python \
        security-triage-worker:latest /pack/tests/check.py

Creates a CodeQL database of tests/app.js, runs `js/path-injection` (javascript-queries 2.4.6) and
`queries/strict_prefix_path.ql`, and checks which handlers each reports. Each handler's comment in app.js says whether
the variant must report it. Exits 1 on any difference.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

PACK = Path(__file__).resolve().parents[1]
STANDARD = next(Path("/opt/codeql/qlpacks/codeql/javascript-queries").glob("*/Security/CWE-022/TaintedPath.ql"))
EXPECTED = {"standard": {"/none"}, "strict": {"/no-sep", "/none"}}


def handlers(sarif, source):
    lines = source.read_text(encoding="utf-8").splitlines()
    found = set()
    for run in json.loads(sarif.read_text(encoding="utf-8"))["runs"]:
        for result in run["results"]:
            line = result["locations"][0]["physicalLocation"]["region"]["startLine"]
            for index in range(line - 1, -1, -1):
                if lines[index].startswith("app.get("):
                    found.add(lines[index].split('"')[1])
                    break
    return found


def main():
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        source = work / "src"
        source.mkdir()
        (source / "app.js").write_bytes((PACK / "tests" / "app.js").read_bytes())
        db = work / "db"
        subprocess.run(["codeql", "database", "create", str(db), "--language=javascript", "--source-root", str(source),
                        "--build-mode=none"], check=True, capture_output=True)
        out = {}
        for name, query, extra in (("standard", STANDARD, []),
                                   ("strict", PACK / "queries" / "strict_prefix_path.ql", [f"--additional-packs={PACK}"])):
            sarif = work / f"{name}.sarif"
            subprocess.run(["codeql", "database", "analyze", str(db), str(query), "--format=sarif-latest",
                            "--output", str(sarif), "--rerun", *extra], check=True, capture_output=True)
            out[name] = handlers(sarif, source / "app.js")
    ok = out == EXPECTED
    print(json.dumps({k: sorted(v) for k, v in out.items()}), "OK" if ok else f"EXPECTED {EXPECTED}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
