"""Code-only labeling packets for every unit of the standalone development run (development data).

    python -I artifacts/cwe22js-eval/dev/make_unit_packets.py

Reads dev/dev-score.json (units per snapshot) and ghsa/cases-development.json. Each unit is shown as
the repository, the commit, the file, the line and the code around it (40 lines on each side) at
that commit, from the local read-only clone. A packet names no tool, rule, decision or known site and
holds no advisory. Writes dev/unit-packets/D-<n>.md (20 units each) and dev/unit-keys.json.
"""

import json
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
GHSA = HERE.parent / "ghsa"
CONTEXT = 40
PER_PACKET = 20


def code(repo, commit, path, line):
    shown = subprocess.run(["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null", "show", f"{commit}:{path}"],
                           capture_output=True)
    lines = shown.stdout.decode("utf-8", errors="replace").splitlines()
    first, last = max(1, line - CONTEXT), min(len(lines), line + CONTEXT)
    return "\n".join(f"{n:5d}{'>' if n == line else ' '} {lines[n - 1]}" for n in range(first, last + 1))


def main():
    cases = {c["case"]: c for c in json.loads((GHSA / "cases-development.json").read_bytes())["cases"]}
    score = json.loads((HERE / "dev-score.json").read_bytes())
    units = []
    for key, places in sorted(score["units_per_snapshot"].items()):
        case, role = key.split("|")
        for path, line, _ in places:
            units.append((case, role, path, line))
    folder = HERE / "unit-packets"
    folder.mkdir(exist_ok=True)
    keys = []
    for start in range(0, len(units), PER_PACKET):
        chunk = units[start:start + PER_PACKET]
        parts = [f"# Development units D-{start // PER_PACKET + 1}", ""]
        for case, role, path, line in chunk:
            meta = cases[case]
            commit = meta["parent_commit"] if role == "pre" else meta["fix_commit"]
            key = f"{case}|{role}|{path}|{line}"
            keys.append(key)
            repo = GHSA / "repos" / meta["repository"].replace("/", "__")
            parts += [f"## {key}", "", f"- Repository `{meta['repository']}`, commit `{commit}`, file `{path}`, line {line}",
                      f"- Local read-only clone: `ghsa/repos/{meta['repository'].replace('/', '__')}`", "",
                      "```js", code(repo, commit, path, line), "```", ""]
        (folder / f"D-{start // PER_PACKET + 1}.md").write_bytes("\n".join(parts).encode("utf-8"))
    (HERE / "unit-keys.json").write_bytes(json.dumps(keys, indent=1).encode())
    print(len(units), "units in", (len(units) + PER_PACKET - 1) // PER_PACKET, "packets")


if __name__ == "__main__":
    main()
