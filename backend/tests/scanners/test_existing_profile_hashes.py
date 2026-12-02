"""Every profile that existed at commit be4497a still loads, with the manifest hash it had.

`tests/golden/integration/profile-hashes-be4497a.json` was written from a clean checkout of
be4497a, before the cell layer existed. A profile added later is not in it and is not checked
here; a profile in it that is missing, fails to load or has another hash is a regression: an
existing profile was changed, or the loader no longer accepts it.

To regenerate (only when the base commit itself changes): UPDATE_GOLDEN=1 uv run pytest <file>.
"""

import json
import os
from pathlib import Path

from app.scanners.profile import load_any_profile

ROOT = Path(__file__).resolve().parents[3]
GOLDEN = (
    Path(__file__).resolve().parents[1] / "golden" / "integration" / "profile-hashes-be4497a.json"
)
UPDATE = os.environ.get("UPDATE_GOLDEN") == "1"


def _loaded() -> dict[str, dict[str, str]]:
    found: dict[str, dict[str, str]] = {}
    for manifest in sorted((ROOT / "profiles").glob("*/profile.json")):
        relative = manifest.relative_to(ROOT).as_posix()
        profile = load_any_profile(ROOT, relative)
        found[relative] = {
            "profile_id": profile.profile_id,
            "manifest_sha256": profile.manifest_sha256,
            "type": type(profile).__name__,
        }
    return found


def test_every_profile_of_the_base_commit_loads_with_its_hash():
    loaded = _loaded()
    if UPDATE:
        GOLDEN.parent.mkdir(parents=True, exist_ok=True)
        GOLDEN.write_text(
            json.dumps(loaded, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
        )
    recorded = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert len(recorded) == 76
    assert {name: loaded.get(name) for name in recorded} == recorded


def test_the_cell_layer_adds_no_profile_manifest():
    """Cells live in profiles/cells/ under their own file names: no profile loader meets them."""
    assert not list((ROOT / "profiles" / "cells").glob("*/profile.json"))
    assert not (ROOT / "profiles" / "cells" / "profile.json").exists()
