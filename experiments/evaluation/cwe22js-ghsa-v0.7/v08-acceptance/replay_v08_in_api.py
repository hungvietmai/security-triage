"""Inside the worker container: rebuild the CWE-22 JavaScript units of stored scans from their raw SARIF.

    SCANS=id,id,... docker compose exec -T -e SCANS worker python - < artifacts/cwe22js-eval/replay_v08_in_api.py

The worker image holds the profiles (the API image does not). Scan IDs come from the environment
variable SCANS, comma-separated, because the script itself is read from stdin. For each stored multi-cwe-v0.7 scan: load the raw
SARIF its pass codeql-path-traversal-js stored, read it with the worker's own SARIF reader, and make
units twice with the detection member's own unit step: as multi-cwe-v0.7 does (family
path-traversal-js, member path-traversal-js-v0.1, pass codeql-path-traversal-js) and as
multi-cwe-v0.8 would (family path-traversal, member path-traversal-js-v0.2, pass
codeql-path-traversal). Prints one JSON object. Nothing is scanned or written.
"""

import json
import os
import tempfile
import uuid
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import engine
from app.core.storage import get_s3_client
from app.features.scans.models import Scan, ToolRun
from app.features.sources.models import SourceSnapshot
from app.features.triage.models import LocationUnit
from app.scanners.profile import load_member_profile
from app.scanners.sarif import sarif_findings
from app.workflows.scans.detection import DETECTION_UNIT_VERSION, keep_detected

settings = get_settings()
s3 = get_s3_client()
MEMBERS = {
    "v07": ("path-traversal-js", "path-traversal-js-v0.1", "codeql-path-traversal-js"),
    "v08": ("path-traversal", "path-traversal-js-v0.2", "codeql-path-traversal"),
}


def replay(findings, snapshot, version, complete):
    family, member_id, name = MEMBERS[version]
    member = load_member_profile(settings.triage_root, f"profiles/{member_id}/profile.json")
    renamed = []
    for finding in findings:
        index = finding["raw_id"].split(":", 1)[1]
        renamed.append({**finding, "raw_id": f"{name}:{index}", "tool": "codeql"})
    units, assessments = keep_detected(
        renamed, snapshot_sha256=snapshot, family=family, rules=member.rules["javascript"],
        priority=member.priority, complete=complete,
        provenance={"reconciler_version": DETECTION_UNIT_VERSION},
    )
    decided = {a["unit_id"]: a for a in assessments}
    return [
        {
            "unit_id": u["unit_id"], "path": u["path"], "region": u["reported_region"],
            "raw_finding_ids": u["raw_finding_ids"],
            "priority": decided[u["unit_id"]]["priority"],
            "decision_id": decided[u["unit_id"]]["decision_id"],
            "disposition": decided[u["unit_id"]]["disposition"],
            "kept_because": decided[u["unit_id"]]["adjudication"]["kept_because"],
            "reason": decided[u["unit_id"]]["reason"],
        }
        for u in units
    ]


out = {}
with Session(engine) as session, tempfile.TemporaryDirectory() as tmp:
    for scan_id in [s for s in os.environ["SCANS"].split(",") if s]:
        scan = session.get_one(Scan, uuid.UUID(scan_id))
        snapshot = session.get_one(SourceSnapshot, scan.snapshot_id).sha256
        run = session.scalars(
            select(ToolRun).where(ToolRun.scan_id == scan.id, ToolRun.language == "javascript",
                                  ToolRun.tool == "codeql-path-traversal-js")
        ).first()
        stored = session.scalars(
            select(LocationUnit.unit_key).where(LocationUnit.scan_id == scan.id,
                                                LocationUnit.analysis_family == "path-traversal-js")
        ).all()
        row = {"profile": scan.config.get("profile_id"), "pass": run.status if run else None,
               "stored_unit_keys": sorted(stored)}
        if run is not None and run.result_key:
            path = Path(tmp) / f"{scan_id}.sarif"
            path.write_bytes(s3.get_object(Bucket=settings.s3_bucket, Key=run.result_key)["Body"].read())
            findings, _ = sarif_findings(path, "codeql-path-traversal-js", snapshot)
            complete = run.status == "completed"
            row["alerts"] = len(findings)
            row["v07"] = replay(findings, snapshot, "v07", complete)
            row["v08"] = replay(findings, snapshot, "v08", complete)
        out[scan_id] = row
print(json.dumps(out))
