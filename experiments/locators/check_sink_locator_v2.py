"""Check sink-locator-v2-javascript.yaml against its synthetic cases with the pinned Semgrep.

Run inside the worker image, from the repository copy at /srv/triage or from a read-only mount:

    docker compose exec -T worker python - < experiments/locators/check_sink_locator_v2.py
    docker run --rm --network none -v <repository>:/repo:ro <worker image> \
        python /repo/experiments/locators/check_sink_locator_v2.py /repo

Lines of fixtures/sink-locator-v2-cases.js and .ts ending in "// locate" must be reported, lines
ending in "// skip" must not. The cases are copied to a temporary folder and only parsed.
"""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else "/srv/triage")
LOCATORS = ROOT / "experiments" / "locators"
CASES = ("sink-locator-v2-cases.js", "sink-locator-v2-cases.ts")


def main():
    folder = Path(tempfile.mkdtemp())
    rules = folder / "rules.yaml"
    shutil.copy(LOCATORS / "sink-locator-v2-javascript.yaml", rules)
    for name in CASES:
        shutil.copy(LOCATORS / "fixtures" / name, folder / name)
    done = subprocess.run(
        ["semgrep", "scan", "--config", str(rules), "--json", "--quiet", "--metrics=off",
         "--disable-version-check", *CASES],
        cwd=folder, capture_output=True, text=True, encoding="utf-8", check=False,
    )
    output = json.loads(done.stdout)
    wrong, total = [], 0
    for name in CASES:
        reported = {r["start"]["line"] for r in output["results"] if r["path"] == name}
        lines = (folder / name).read_text(encoding="utf-8").splitlines()
        for number, line in enumerate(lines, 1):
            expected = line.rstrip().endswith("// locate")
            if not expected and not line.rstrip().endswith("// skip"):
                continue
            total += 1
            if expected != (number in reported):
                wrong.append((name, number, "missed" if expected else "reported"))
    errors = [e.get("message", "")[:120] for e in output.get("errors", [])]
    print(f"{total - len(wrong)}/{total} cases as expected; wrong: {wrong}; semgrep errors: {errors}")
    return 1 if wrong or errors else 0


if __name__ == "__main__":
    sys.exit(main())
