"""Inside the api container: store a local folder as a ready snapshot and queue scans of it.

    python seed_local_scan.py NAME DIR -- PROFILE ...

Used by the five-family demo (docs/demo/README.md): the scan form accepts GitHub and npm sources
only, while the demo input is a local folder of synthetic files. The steps are the application's
own: the folder is packed as a gzip tar (every file under `src/`, relative paths kept, mtime 0, so
the same folder always gives the same SHA-256), written to the object store, recorded as a "ready"
snapshot of a new project, and each scan is sent through the real Celery queue. Prints one JSON
line with the project, the snapshot SHA-256 and the scan IDs. Nothing in the folder is executed.
"""

import gzip
import hashlib
import io
import json
import sys
import tarfile
import uuid
from pathlib import Path

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import engine
from app.core.storage import get_s3_client
from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.workers import celery_app  # noqa: F401  (the configured Celery app)
from app.workflows.scans.task import run_scan

separator = sys.argv.index("--")
name, folder, profiles = sys.argv[1], Path(sys.argv[2]), sys.argv[separator + 1 :]

buffer = io.BytesIO()
with (
    gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as compressed,
    tarfile.open(fileobj=compressed, mode="w") as bundle,
):
    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        data = path.read_bytes()
        entry = tarfile.TarInfo(f"src/{path.relative_to(folder).as_posix()}")
        entry.size = len(data)
        bundle.addfile(entry, io.BytesIO(data))
archive = buffer.getvalue()

settings = get_settings()
snapshot_id = uuid.uuid4()
key = f"snapshots/{snapshot_id}.tgz"
get_s3_client().put_object(Bucket=settings.s3_bucket, Key=key, Body=archive)
with Session(engine) as session:
    project = Project(name=name)
    session.add(project)
    session.flush()
    session.add(
        SourceSnapshot(
            id=snapshot_id,
            project_id=project.id,
            bucket=settings.s3_bucket,
            object_key=key,
            sha256=hashlib.sha256(archive).hexdigest(),
            size_bytes=len(archive),
            status="ready",
        )
    )
    session.flush()
    scans = {}
    for profile in profiles:
        scan = Scan(snapshot_id=snapshot_id, config={"profile": profile})
        session.add(scan)
        session.flush()
        scans[profile] = str(scan.id)
    session.commit()
    project_id = str(project.id)
for scan_id in scans.values():
    run_scan.delay(scan_id)
print(json.dumps({"project": project_id, "snapshot_sha256": hashlib.sha256(archive).hexdigest(), "scans": scans}))
