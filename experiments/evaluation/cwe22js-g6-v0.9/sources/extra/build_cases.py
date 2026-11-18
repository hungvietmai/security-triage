"""Build the case list of one split of the second supplementary source.

    python -I artifacts/cwe22js-eval/extra/build_cases.py development CAP
    python -I artifacts/cwe22js-eval/extra/build_cases.py held_out CAP LOCK_FILE

Runs `main` of ../ghsa/build_cases.py unchanged on this folder's candidates.json, with this folder's repos/,
archives/ and diffs/: the same case rules (one case per repository, a single-parent fix commit, an eligible
JavaScript/TypeScript file changed, at most 400 changed lines, both archives within the application's
limits). The evaluation split is stored as `held_out`; it is refused unless LOCK_FILE exists, because it stays
sealed until the filter rule, its profile and the scoring are locked.
"""

import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main(split, cap, lock=None):
    if split == "held_out" and not (lock and Path(lock).is_file()):
        raise SystemExit("the evaluation split is sealed until the rule is locked: give the lock file")
    spec = importlib.util.spec_from_file_location("cwe22_ghsa_build", HERE.parent / "ghsa" / "build_cases.py")
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    base.HERE, base.REPOS, base.ARCHIVES, base.DIFFS = HERE, HERE / "repos", HERE / "archives", HERE / "diffs"
    base.main(split, cap)


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else None)
