"""Select the candidates to label and write code-only packets, after the scans and before scoring.

    python -I artifacts/cwe78-js-eval/ghsa/make_candidate_packets.py

Units come from completed scans on the pinned bytes and the frozen profile (score.units_of, the
same unit as the scoring). Selected, as protocol section 4 fixes:

- every unit filtered by any rule, on any snapshot;
- every unit of a pre-patch snapshot when there are at most CAP of them, otherwise a fixed sample
  of CAP in the order sha256("cwe78-js-label-v1:" + key);
- every unit of a fix commit at a patched site (sites.json, post_line).

Labeler A gets every selected unit. Labeler B gets every filtered unit and every fifth other
selected unit in the same order, mixed into one list sorted by that order, so B cannot tell which
units were filtered. Packets name no tool, priority, decision or known site: only the repository,
commit, file, line and the code (40 lines on each side, from the local read-only clone).

Writes candidate-packets/A-<n>.md and B-<n>.md (25 units each) and candidate-selection.json, which
is not given to labelers.
"""

import hashlib
import importlib.util
import json
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
CAP = 300
CONTEXT = 40
PER_PACKET = 25
SEED = "cwe78-js-label-v1:"


def _score():
    spec = importlib.util.spec_from_file_location("score", HERE / "score.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def order(key):
    return hashlib.sha256((SEED + key).encode()).hexdigest()


def code(repository, commit, path, line):
    repo = HERE / "repos" / repository.replace("/", "__")
    shown = subprocess.run(["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null", "show", f"{commit}:{path}"],
                           capture_output=True)
    if shown.returncode != 0:
        return "(file not readable at this commit)"
    lines = shown.stdout.decode("utf-8", errors="replace").splitlines()
    first, last = max(1, line - CONTEXT), min(len(lines), line + CONTEXT)
    return "\n".join(f"{n:5d}{'>' if n == line else ' '} {lines[n - 1]}" for n in range(first, last + 1))


def main():
    score = _score()
    cases = {c["case"]: c for c in json.loads((HERE / "cases.json").read_bytes())["cases"]}
    sites = {s["case"]: s for s in json.loads((HERE / "sites.json").read_bytes())["cases"]}
    frozen = json.loads((HERE / "FREEZE.json").read_bytes())
    (profile_sha256,) = frozen["profile_manifest"].values()
    units = {}
    for case in cases:
        for role in ("pre", "post"):
            folder = HERE / "runs" / case / role
            if not (folder / "manifest.json").is_file():
                continue
            manifest = json.loads((folder / "manifest.json").read_bytes())
            report = json.loads((folder / "report.json").read_bytes())
            if manifest["scan_status"] != "completed" or not manifest["pinned_bytes"] or \
                    report.get("profile_sha256") != profile_sha256:
                continue
            for (path, line), unit in score.units_of(report).items():
                if isinstance(line, int):
                    units[f"{case}|{role}|{path}|{line}"] = unit
    filtered = {k for k, u in units.items() if u["filtered"]}
    pre = sorted((k for k in units if k.split("|")[1] == "pre"), key=order)
    pre_selected = set(pre if len(pre) <= CAP else pre[:CAP])
    patched = set()
    for case, record in sites.items():
        for site in record.get("sites", []):
            key = f"{case}|post|{site['file']}|{site.get('post_line')}"
            if key in units:
                patched.add(key)
    selected = sorted(filtered | pre_selected | patched, key=order)
    others = [k for k in selected if k not in filtered]
    second = sorted(filtered | set(others[::5]), key=order)
    folder = HERE / "candidate-packets"
    folder.mkdir(exist_ok=True)
    for labeler, keys in (("A", selected), ("B", second)):
        for index in range(0, len(keys), PER_PACKET):
            chunk = keys[index:index + PER_PACKET]
            parts = [f"# Packet {labeler}-{index // PER_PACKET + 1}", "",
                     "Label every unit as LABELING.md part 2 says. Answer with one JSON object per unit: "
                     '{"key", "label", "class", "reasoning", "labeler"}.', ""]
            for key in chunk:
                case, role, path, line = key.split("|")
                commit = cases[case]["parent_commit"] if role == "pre" else cases[case]["fix_commit"]
                parts += [f"## {key}", "", f"- Repository: `{cases[case]['repository']}`", f"- Commit: `{commit}`",
                          f"- File: `{path}`, line {line}", "", "```js", code(cases[case]["repository"], commit, path, int(line)),
                          "```", ""]
            (folder / f"{labeler}-{index // PER_PACKET + 1}.md").write_text("\n".join(parts), encoding="utf-8")
    (HERE / "candidate-selection.json").write_text(json.dumps({
        "units": len(units), "filtered": sorted(filtered), "pre_units": len(pre),
        "pre_selected": len(pre_selected), "patched": sorted(patched),
        "labeler_A": selected, "labeler_B": second}, indent=1), encoding="utf-8")
    print(json.dumps({"units": len(units), "filtered": len(filtered), "pre": len(pre), "selected": len(selected),
                      "second": len(second)}))


if __name__ == "__main__":
    main()
