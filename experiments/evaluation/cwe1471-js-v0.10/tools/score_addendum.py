"""Addendum D1 (DEVIATIONS.md): score cases the locked scoring script does not name, with its functions.

    PYTHONPATH=backend python -X utf8 artifacts/cwe1471-eval/tools/score_addendum.py CASE OUT_JSON

`hono-92p4`: the fix pair of GHSA-92p4-j3wq-jmqx (61f7c59e, b0af6bb), classes U1, U2, U4 of the probe set,
the form gate of validator.ts. `hono-d88-as-92p4`: the snapshots of the main table (34f90432, d88fab37) read
with the classes of GHSA-92p4. tools/score_cwe1471.py is imported, not changed.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import score_cwe1471 as locked  # noqa: E402

BASE = locked.BASE
GHSA_92P4 = {
    "gate_file": "src/validator/validator.ts",
    "gate_lines": (95, 115),
    "files": ("src/validator/validator.ts", "src/utils/body.ts"),
    "media": None,
    "classes": ("U1", "U2", "U4"),
    "unaffected_media": (),
}
locked.CASES["hono-92p4"] = {**GHSA_92P4, "folder": BASE / "extra"}
locked.CASES["hono-d88-as-92p4"] = {**GHSA_92P4, "folder": BASE}

if __name__ == "__main__":
    locked.main(*sys.argv[1:])
