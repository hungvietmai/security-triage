"""Code-only labeling packets for the units of one split, after its scans and before scoring.

    python -I artifacts/cwe22js-eval/ghsa/make_unit_packets.py SPLIT

Units: every unit of the family path-traversal-js in every scan of runs-SPLIT whose report exists
(completed or partial; a failed scan has none), keyed case|role|path|start line. Labeler A gets every
unit; labeler B gets every fifth unit in the order sha256("cwe22-js-label-v1:" + key) (and every
filtered unit, if any), mixed into one list in that order, so B cannot tell why a unit is in it. A
packet names no tool, rule, priority, decision or known site and holds no advisory: only the
repository, commit, file, line and the code (40 lines on each side, from the local read-only clone).
Writes unit-packets-SPLIT/A-<n>.md, B-<n>.md (25 units each) and unit-selection-SPLIT.json, which is
not given to labelers.
"""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FAMILY = "path-traversal-js"
CONTEXT = 40
PER_PACKET = 25
SEED = "cwe22-js-label-v1:"


def code(repo, commit, path, line):
    shown = subprocess.run(["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null", "show", f"{commit}:{path}"],
                           capture_output=True)
    lines = shown.stdout.decode("utf-8", errors="replace").splitlines()
    first, last = max(1, line - CONTEXT), min(len(lines), line + CONTEXT)
    return "\n".join(f"{n:5d}{'>' if n == line else ' '} {lines[n - 1]}" for n in range(first, last + 1))


def main(split):
    cases = {c["case"]: c for c in json.loads((HERE / f"cases-{split}.json").read_bytes())["cases"]}
    units, filtered = [], set()
    for case in cases:
        for role in ("pre", "post"):
            report_file = HERE / f"runs-{split}" / case / role / "report.json"
            if not report_file.is_file():
                continue
            for c in json.loads(report_file.read_bytes()).get("candidates", []):
                if c.get("analysis_family") != FAMILY or c.get("start_line") is None:
                    continue
                key = f"{case}|{role}|{c['path']}|{c['start_line']}"
                units.append(key)
                if c["disposition"] == "filtered":
                    filtered.add(key)
    units = sorted(set(units), key=lambda k: hashlib.sha256((SEED + k).encode()).hexdigest())
    second = [k for i, k in enumerate(units) if k in filtered or i % 5 == 0]
    folder = HERE / f"unit-packets-{split}"
    folder.mkdir(exist_ok=True)
    for who, chosen in (("A", units), ("B", second)):
        for start in range(0, len(chosen), PER_PACKET):
            parts = [f"# Units {who}-{start // PER_PACKET + 1}", ""]
            for key in chosen[start:start + PER_PACKET]:
                case, role, path, line = key.split("|")
                meta = cases[case]
                commit = meta["parent_commit"] if role == "pre" else meta["fix_commit"]
                repo = HERE / "repos" / meta["repository"].replace("/", "__")
                parts += [f"## {key}", "", f"- Repository `{meta['repository']}`, commit `{commit}`, file `{path}`, line {line}",
                          f"- Local read-only clone: `repos/{meta['repository'].replace('/', '__')}`", "",
                          "```js", code(repo, commit, path, int(line)), "```", ""]
            (folder / f"{who}-{start // PER_PACKET + 1}.md").write_bytes("\n".join(parts).encode("utf-8"))
    (HERE / f"unit-selection-{split}.json").write_bytes(json.dumps(
        {"units": units, "labeler_B": second, "filtered": sorted(filtered)}, indent=1).encode())
    print(len(units), "units;", len(second), "for labeler B;", len(filtered), "filtered")


if __name__ == "__main__":
    main(sys.argv[1])
