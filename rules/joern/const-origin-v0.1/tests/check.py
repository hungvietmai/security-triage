"""Check confirm.sc against the synthetic cases in tests/py.

Run where Joern and Python are both installed (the worker image built with Joern):

    python rules/joern/const-origin-v0.1/tests/check.py

A line that ends with `# expect: kept ...` is a call whose command can change: Joern must not confirm
it, and confirming one fails the check (exit 1). A line that ends with `# expect: proven` is a call
built from constants; Joern may miss some of them (the item is then kept by rule G9), so the check
lists the misses and fails only when their number changes from EXPECTED_MISSES. The cases are only
parsed into a graph, never run.
"""

import ast
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

PACK = Path(__file__).resolve().parent.parent
MARK = re.compile(r"#\s*expect:\s*(proven|kept)(?:\s+\S+)?\s*$")
SINKS = {
    "os.system", "os.popen", "os.execv", "os.execvp", "os.execl", "os.execlp",
    "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
    "subprocess.Popen", "subprocess.getoutput", "subprocess.getstatusoutput",
}  # fmt: skip
# Calls built from constants that this version of the script does not confirm: a list bound to a
# name (two cases), str.format and str.join on a literal.
EXPECTED_MISSES = 4


def dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ".".join(reversed([*parts, node.id])) if isinstance(node, ast.Name) else None


def main():
    cases = PACK / "tests" / "py"
    expected = {}
    for path in sorted(cases.glob("*.py")):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        for number, line in enumerate(source.splitlines(), 1):
            match = MARK.search(line)
            if match:
                (call,) = [
                    node
                    for node in ast.walk(tree)
                    if isinstance(node, ast.Call)
                    and node.lineno == number
                    and dotted(node.func) in SINKS
                ]
                expected[(path.name, number)] = (dotted(call.func), match.group(1))
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        seeds = work / "seeds.json"
        seeds.write_text(
            json.dumps([[path, line, sink] for (path, line), (sink, _) in expected.items()]),
            encoding="utf-8",
        )
        subprocess.run(
            ["joern-parse", str(cases), "--language", "PYTHONSRC", "-o", str(work / "cpg.bin")],
            check=True, capture_output=True, text=True, encoding="utf-8", cwd=work,
        )  # fmt: skip
        subprocess.run(
            ["joern", "--script", str(PACK / "confirm.sc"), "--param", f"cpgFile={work / 'cpg.bin'}",
             "--param", f"seedsFile={seeds}", "--param", f"outFile={work / 'out.json'}"],
            check=True, capture_output=True, text=True, encoding="utf-8", cwd=work,
        )  # fmt: skip
        rows = json.loads((work / "out.json").read_text(encoding="utf-8"))
    confirmed = {(row["path"], row["line"]) for row in rows if row["status"] == "confirmed"}
    unsafe = sorted(key for key, (_, want) in expected.items() if want == "kept" and key in confirmed)
    missed = sorted(key for key, (_, want) in expected.items() if want == "proven" and key not in confirmed)
    print(f"{len(expected)} cases, {len(confirmed)} confirmed, {len(missed)} constant calls not confirmed")
    for key in unsafe:
        print("FAIL confirmed a call whose command can change:", key)
    for key in missed:
        print("not confirmed:", key)
    if len(missed) != EXPECTED_MISSES:
        print(f"FAIL expected {EXPECTED_MISSES} misses, got {len(missed)}")
    return 1 if unsafe or len(missed) != EXPECTED_MISSES else 0


if __name__ == "__main__":
    sys.exit(main())
