"""Inside the worker container: the raw SARIF results a scan's tool run stored, for comparison.

    PAIRS=scan_id:tool:language,... docker compose exec -T -e PAIRS worker python - < this file

For each pair, loads the SARIF file the tool run stored (tool_runs.result_key) and prints its results
array and the run's status, as one JSON object keyed "scan_id:tool:language". Nothing is changed.
"""

import json
import os
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import engine
from app.core.storage import get_s3_client
from app.features.scans.models import ToolRun

settings = get_settings()
s3 = get_s3_client()
out = {}
with Session(engine) as session:
    for pair in [p for p in os.environ["PAIRS"].split(",") if p]:
        scan_id, tool, language = pair.split(":")
        run = session.scalars(
            select(ToolRun).where(ToolRun.scan_id == uuid.UUID(scan_id), ToolRun.tool == tool,
                                  ToolRun.language == language)
        ).first()
        if run is None or not run.result_key:
            out[pair] = {"status": run.status if run else None, "results": None}
            continue
        doc = json.loads(s3.get_object(Bucket=settings.s3_bucket, Key=run.result_key)["Body"].read())
        out[pair] = {"status": run.status, "key": run.result_key,
                     "results": [r for sarif_run in doc.get("runs", []) for r in sarif_run.get("results", [])]}
print(json.dumps(out))
