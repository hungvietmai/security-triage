"""Run both arms of the ablation with the worker's own composite pipeline, inside the locked worker image.

    docker run ... -v <ablation>:/srv/triage/ablation:ro -v <sources>:/sources:ro -v <out>:/out \
        security-triage-worker:v010-dev python /srv/triage/ablation/run_ablation.py

For each snapshot under /sources (one folder per snapshot) and each arm: copy the source, run
`scan_language_families` for JavaScript with the arm's members, and write the parser-differential family's
units and assessments, with what each gate's assessment says, to /out/<arm>/<snapshot>.json.
"""

import json
import shutil
import sys
import tempfile
import time
from pathlib import Path

from app.core.config import get_settings
from app.scanners.profile import load_any_profile
from app.workflows.scans.families import members_of, scan_language_families

ARMS = ("with-crosscheck", "no-crosscheck")
FAMILY = "parser-differential"


def files_of(root: Path) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def main() -> None:
    settings = get_settings()
    for snapshot in sorted(p for p in Path("/sources").iterdir() if p.is_dir()):
        for arm in ARMS:
            profile = load_any_profile(settings.triage_root, f"ablation/{arm}/profile.json")
            work = Path(tempfile.mkdtemp())
            source = work / "src"
            shutil.copytree(snapshot, source)
            output = work / "out"
            output.mkdir()
            started = time.monotonic()
            result = scan_language_families(
                "javascript",
                members=members_of(profile),
                settings=settings,
                source=source,
                files=files_of(source),
                output=output,
                snapshot_sha256=snapshot.name,
            )
            seconds = round(time.monotonic() - started, 1)
            part = next(f for f in result.families if f.family == FAMILY)
            decided = {a["unit_id"]: a for a in part.assessments}
            rows = []
            for unit in part.units:
                a = decided[unit["unit_id"]]
                checked = ((a.get("adjudication") or {}).get("examined") or {}).get("crosscheck") or {}
                rows.append({
                    "path": unit["path"], "start_line": unit["reported_region"]["startLine"],
                    "disposition": a["disposition"], "decision_id": a["decision_id"],
                    "kept_because": (a.get("adjudication") or {}).get("kept_because"),
                    "witness_classes": sorted({(w["class"], w["media"]) for w in checked.get("witnesses", [])}),
                })
            record = {"arm": arm, "snapshot": snapshot.name, "profile_sha256": profile.manifest_sha256,
                      "status": result.status, "family_status": part.status,
                      "steps": {k: v.get("status") for k, v in result.steps.items()}, "seconds": seconds, "units": rows}
            target = Path("/out") / arm / f"{snapshot.name}.json"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
            print(arm, snapshot.name, result.status, part.status, len(rows), seconds, flush=True)
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
