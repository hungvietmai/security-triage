"""Fakes and stored data for the data-management tests.

`MemoryStore` stands in for the S3 client (SeaweedFS) and `MemoryQueue` for the Redis broker; both
fail on request so a test can stop a removal half-way. `seed_tree` writes a project as the worker
leaves it: snapshots with stored archives, scans with tool runs, findings, units, assessments (one
with an evidence dossier), stored SARIF and logs, and reviewer verdicts.
"""

import base64
import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.projects.models import Project
from app.features.reviews.models import UnitReview
from app.features.scans.models import Scan, ToolRun
from app.features.sources.models import SourceSnapshot
from app.features.triage.models import LocationUnit, UnitAssessment
from tests.workflows.scans import seed

BUCKET = get_settings().s3_bucket
# Stored long ago: older than any grace period of the integrity check.
OLD = datetime(2026, 1, 1, tzinfo=UTC)
UNITS: list[seed.UnitRow] = [
    ("a", "review", "review", "P1"),
    ("b", "review", "reference", "P2"),
    ("c", "filtered", None, "P3"),
]


class StoreDown(Exception):
    pass


class MemoryStore:
    """The S3 calls the application makes, on a dict; `fail_deletes` makes deletions fail."""

    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}
        self.modified: dict[tuple[str, str], datetime] = {}
        self.fail_deletes = False
        self.deleted: list[tuple[str, str]] = []

    def put_object(
        self,
        Bucket: str,  # noqa: N803 (boto3 names)
        Key: str,  # noqa: N803
        Body: Any,  # noqa: N803
        modified: datetime = OLD,
    ) -> None:
        self.objects[(Bucket, Key)] = Body if isinstance(Body, bytes) else Body.read()
        self.modified[(Bucket, Key)] = modified

    def delete_object(self, Bucket: str, Key: str) -> None:  # noqa: N803
        if self.fail_deletes:
            raise StoreDown("object store unavailable")
        self.objects.pop((Bucket, Key), None)
        self.deleted.append((Bucket, Key))

    def list_objects_v2(
        self,
        Bucket: str,  # noqa: N803 (boto3 names)
        Prefix: str = "",  # noqa: N803
        MaxKeys: int = 1000,  # noqa: N803
        ContinuationToken: str | None = None,  # noqa: N803
    ) -> Any:
        if self.fail_deletes:
            raise StoreDown("object store unavailable")
        keys = sorted(k for b, k in self.objects if b == Bucket and k.startswith(Prefix))
        start = int(ContinuationToken or 0)
        page = keys[start : start + MaxKeys]
        listed: dict[str, Any] = {
            "Contents": [
                {
                    "Key": key,
                    "Size": len(self.objects[(Bucket, key)]),
                    "LastModified": self.modified[(Bucket, key)],
                }
                for key in page
            ],
            "IsTruncated": start + MaxKeys < len(keys),
        }
        if listed["IsTruncated"]:
            listed["NextContinuationToken"] = str(start + MaxKeys)
        return listed

    def keys(self, bucket: str | None = None) -> set[str]:
        return {key for b, key in self.objects if bucket is None or b == bucket}


def run_scan_message(scan_id: str) -> bytes:
    """A `scans.run_scan` message as Celery's Redis transport stores it."""
    body = json.dumps([[scan_id], {}, {"callbacks": None, "errbacks": None, "chain": None}])
    return json.dumps(
        {
            "body": base64.b64encode(body.encode()).decode(),
            "content-encoding": "utf-8",
            "content-type": "application/json",
            "headers": {"lang": "py", "task": "scans.run_scan", "id": str(uuid.uuid4())},
            "properties": {"body_encoding": "base64", "delivery_tag": str(uuid.uuid4())},
        }
    ).encode()


@dataclass
class MemoryQueue:
    """The Redis list and hash Celery uses, with the commands the application calls."""

    lists: dict[str, list[bytes]] = field(default_factory=dict)
    hashes: dict[str, dict[bytes, bytes]] = field(default_factory=dict)
    down: bool = False

    def _check(self) -> None:
        if self.down:
            raise ConnectionError("redis unavailable")

    def lrange(self, name: str, start: int, end: int) -> list[bytes]:
        self._check()
        return list(self.lists.get(name, []))

    def lrem(self, name: str, count: int, value: Any) -> int:
        self._check()
        raw = value.encode() if isinstance(value, str) else value
        items = self.lists.get(name, [])
        if raw in items:
            items.remove(raw)
            return 1
        return 0

    def hgetall(self, name: str) -> dict[bytes, bytes]:
        self._check()
        return dict(self.hashes.get(name, {}))

    def push_scan(self, scan_id: str) -> None:
        self.lists.setdefault("celery", []).insert(0, run_scan_message(scan_id))

    def hold_scan(self, scan_id: str) -> None:
        message = json.loads(run_scan_message(scan_id))
        self.hashes.setdefault("unacked", {})[str(uuid.uuid4()).encode()] = json.dumps(
            [message, "", "celery"]
        ).encode()

    def queued_scans(self) -> list[str]:
        found = []
        for raw in self.lists.get("celery", []):
            body = json.loads(base64.b64decode(json.loads(raw)["body"]))
            found.append(body[0][0])
        return found


@dataclass
class Tree:
    project_id: uuid.UUID
    snapshot_ids: list[uuid.UUID]
    scan_ids: list[uuid.UUID]
    unit_ids: list[uuid.UUID]


def add_artifacts(session: Session, store: MemoryStore, scan_id: uuid.UUID) -> None:
    """Stored SARIF and log of the scan's tool run, named by the scan and the run as the worker
    names them."""
    scan = session.get_one(Scan, scan_id)
    artifacts: dict[str, Any] = {}
    for name, body in (("semgrep.sarif", b'{"runs": []}'), ("semgrep.stderr.log", b"log\n")):
        key = f"scans/{scan_id}/javascript/{name}"
        store.put_object(Bucket=BUCKET, Key=key, Body=body)
        artifacts[f"javascript/{name}"] = {"key": key, "sha256": "0" * 64, "size": len(body)}
    scan.artifacts = artifacts
    for run in session.query(ToolRun).filter(ToolRun.scan_id == scan_id):
        run.result_key = artifacts["javascript/semgrep.sarif"]["key"]
        run.log_key = artifacts["javascript/semgrep.stderr.log"]["key"]
    session.commit()


def seed_tree(
    session: Session,
    store: MemoryStore,
    *,
    name: str = "Dự án thử",
    protection: str | None = None,
    snapshots: int = 1,
    statuses: tuple[str, ...] = ("completed",),
    coordinate: str = "npm:demo@1.0.0",
    minutes: int = 0,
    profile: str = "command-injection-v0.5",
) -> Tree:
    """A project with `snapshots` snapshots and, in each, one scan per status (with results
    when the status has them)."""
    project = seed.project(session, name)
    project.protection = protection
    project.protection_reason = "thử nghiệm" if protection else None
    snapshot_ids, scan_ids, unit_ids = [], [], []
    for index in range(snapshots):
        source = seed.snapshot(session, project, f"{coordinate}-{index}" if index else coordinate)
        source.size_bytes = 100
        store.put_object(Bucket=source.bucket, Key=source.object_key, Body=b"x" * 100)
        snapshot_ids.append(source.id)
        for offset, status in enumerate(statuses):
            has_result = status in ("completed", "partial")
            seeded = seed.scan(
                session,
                source,
                profile=profile,
                status=status,
                units=UNITS if has_result else [],
                minutes=minutes + index * 10 + offset,
            )
            scan_ids.append(seeded.scan_id)
            unit_ids += list(seeded.unit_ids.values())
            if has_result:
                add_artifacts(session, store, seeded.scan_id)
                unit = session.get_one(LocationUnit, seeded.unit_ids["a"])
                assessment = session.query(UnitAssessment).filter_by(unit_id=unit.id).one()
                assessment.evidence = {**assessment.evidence, "dossier": {"version": "v1"}}
                session.add(
                    UnitReview(
                        scan_id=seeded.scan_id,
                        unit_key="a",
                        verdict="confirmed",
                        created_at=datetime.now(UTC),
                    )
                )
    session.commit()
    return Tree(project.id, snapshot_ids, scan_ids, unit_ids)


def get_project(session: Session, project_id: uuid.UUID) -> Project | None:
    session.expire_all()
    return session.get(Project, project_id)


def counts(session: Session) -> dict[str, int]:
    """Rows of every table a deletion touches."""
    from app.features.findings.models import Finding
    from app.features.storage.models import StorageDeletion
    from app.features.triage.models import UnitFinding

    session.expire_all()
    return {
        model.__tablename__: session.query(model).count()
        for model in (
            Project,
            SourceSnapshot,
            Scan,
            ToolRun,
            Finding,
            LocationUnit,
            UnitFinding,
            UnitAssessment,
            UnitReview,
            StorageDeletion,
        )
    }
