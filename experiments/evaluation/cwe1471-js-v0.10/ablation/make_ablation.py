"""Write the two composite manifests of the ablation (ABLATION.md), paths relative to the triage root.

    python -X utf8 -I artifacts/cwe1471-eval/ablation/make_ablation.py

The ablation folder is mounted at /srv/triage/ablation in the worker image, so the manifests name their files
relative to /srv/triage: the pinned profiles and pack of the image, plus the files written here.
"""

import hashlib
import json
from pathlib import Path

ROOT = Path("D:/security-triage")
HERE = ROOT / "artifacts/cwe1471-eval/ablation"
MEMBER = "profiles/parser-differential-js-v0.1/profile.json"
PRIMARY = "profiles/command-injection-v0.3/profile.json"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    member = json.loads((ROOT / MEMBER).read_text(encoding="utf-8"))
    member.pop("crosscheck")
    nocheck = HERE / "parser-differential-js-v0.1-nocheck" / "profile.json"
    nocheck.parent.mkdir(parents=True, exist_ok=True)
    nocheck.write_text(json.dumps(member, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    spec = HERE / "ABLATION.md"
    for arm, member_path, member_file in (
        ("with-crosscheck", MEMBER, ROOT / MEMBER),
        ("no-crosscheck", "ablation/parser-differential-js-v0.1-nocheck/profile.json", nocheck),
    ):
        manifest = {
            "schema": 2,
            "kind": "composite",
            "profile_id": f"ablation-{arm}",
            "composition": "family-composition-v0.2",
            "members": [
                {"family": "command-injection", "profile_id": "command-injection-v0.3", "profile": PRIMARY},
                {"family": "parser-differential", "profile_id": "parser-differential-js-v0.1", "profile": member_path},
            ],
            "specification": "ablation/ABLATION.md",
            "files": {
                PRIMARY: sha(ROOT / PRIMARY),
                member_path: sha(member_file),
                "ablation/ABLATION.md": sha(spec),
            },
        }
        out = HERE / arm / "profile.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
        print(arm, sha(out)[:12])


if __name__ == "__main__":
    main()
