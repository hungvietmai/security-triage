"""Score the held-out cases added after the lock (DEVIATIONS.md D5) with the locked scoring functions.

    PYTHONPATH=backend python -X utf8 artifacts/cwe1471-eval/tools/score_heldout2.py qwik-r666 OUT_JSON

Written, and hashed in DEVIATIONS.md D5, before the case's sources were fetched. tools/score_cwe1471.py is imported,
not changed.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import score_cwe1471 as locked  # noqa: E402

locked.CASES["qwik-r666"] = {
    "folder": locked.BASE / "heldout2" / "qwik",
    "gate_file": "packages/qwik-city/src/middleware/request-handler/resolve-request-handlers.ts",
    "gate_lines": (1, 100000),
    "files": (
        "packages/qwik-city/src/middleware/request-handler/resolve-request-handlers.ts",
        "packages/qwik-city/src/middleware/request-handler/request-event.ts",
    ),
    "media": None,
    # "malformed" -> M1; "multi-valued" has no class of the probe set (PROTOCOL-CWE1471.md, section 5).
    "classes": ("M1",),
    "unaffected_media": (),
}

if __name__ == "__main__":
    locked.main(*sys.argv[1:])
