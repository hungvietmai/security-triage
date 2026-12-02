"""Write the manifest of a cell that runs a member profile as it is (every switch on).

    uv run python -m scripts.make_cell --root .. --language python --arm A2 \
        --member profiles/command-injection-v0.9/profile.json \
        --cell-id cell-cwe78-python-a2-base-v0.1

The components are read from the member's own config (`cells.describe_components`), so the
manifest declares exactly what the member runs. Turning a switch off, or naming a list policy,
a threat-model mode and a safety policy, is then an edit of the written manifest, in a NEW cell.
The manifest is written with LF line ends; an existing cell is never overwritten.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from app.scanners.cells import CELL_KIND, CELL_SCHEMA, describe_components, load_cell
from app.scanners.profile import language_view, load_member_profile
from app.workflows.scans.families import FAMILIES, FAMILY_OF_PROFILE

SPECIFICATION = "profiles/cells/CELLS.md"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(
    root: Path, member_manifest: str, language: str, cell_id: str, arm: str
) -> dict[str, object]:
    """The manifest of an every-switch-on cell for `member_manifest` and `language`."""
    member = load_member_profile(root, member_manifest)
    family = FAMILY_OF_PROFILE[member.profile_id]
    view = member if list(member.configs) == [language] else language_view(member, [language])
    return {
        "kind": CELL_KIND,
        "schema": CELL_SCHEMA,
        "cell_id": cell_id,
        "family": family,
        "cwe": FAMILIES[family].cwe,
        "language": language,
        "arm": arm,
        "member": {
            "profile_id": member.profile_id,
            "profile": member_manifest,
            "sha256": member.manifest_sha256,
        },
        "components": describe_components(view, language),
        "specification": SPECIFICATION,
        "files": {
            member_manifest: member.manifest_sha256,
            SPECIFICATION: _sha256(root / SPECIFICATION),
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--member", required=True)
    parser.add_argument("--language", required=True)
    parser.add_argument("--cell-id", required=True)
    parser.add_argument("--arm", default="A2")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    relative = f"profiles/cells/{args.cell_id}/cell.json"
    target = root / relative
    if target.exists():
        print(f"{relative} exists; a cell is never overwritten", file=sys.stderr)
        return 1
    manifest = build(root, args.member, args.language, args.cell_id, args.arm)
    target.parent.mkdir(parents=True)
    target.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    cell = load_cell(root, relative)
    print(f"{relative} {cell.manifest_sha256} a2_equivalent={cell.a2_equivalent}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
