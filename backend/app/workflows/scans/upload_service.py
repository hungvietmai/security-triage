"""Store an uploaded ZIP archive (a file, or a folder the browser packed) as a source snapshot.

The archive is checked and converted by `upload_archive` (never extracted to disk, never executed),
stored in the object store as every snapshot is (`snapshots/<id>.tgz`), and recorded `ready` with
its SHA-256 and the provenance kind `user_upload`. Uploading the same bytes to the same project
again returns the existing snapshot. A scan of it is requested with the source kind `snapshot`.
"""

import logging
import shutil
import tempfile
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

from botocore.exceptions import BotoCoreError, ClientError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.features.projects.models import Project
from app.features.sources.models import SourceSnapshot
from app.scanners.acquisition import MAX_ARCHIVE
from app.workflows.data_lifecycle import guard
from app.workflows.scans import listing_service
from app.workflows.scans.exceptions import StorageUnavailable, UploadRejected, UploadTooLarge
from app.workflows.scans.upload_archive import ArchiveRejected, snapshot_archive

if TYPE_CHECKING:
    from types_boto3_s3.client import S3Client

logger = logging.getLogger(__name__)

UPLOAD_KIND = "upload"
UPLOAD_PROVENANCE = "user_upload"
_CHUNK = 1024 * 1024


def _save(stream: BinaryIO, target: Path) -> None:
    """Copy the request body to disk, refusing it as soon as it passes the size limit."""
    written = 0
    with target.open("wb") as out:
        while chunk := stream.read(_CHUNK):
            written += len(chunk)
            if written > MAX_ARCHIVE:
                raise UploadTooLarge(
                    f"The archive is larger than {MAX_ARCHIVE // (1024 * 1024)} MB"
                )
            out.write(chunk)


def _remove_quietly(storage: "S3Client", bucket: str, key: str) -> None:
    try:
        storage.delete_object(Bucket=bucket, Key=key)
    except (BotoCoreError, ClientError):  # the integrity check reports what is left
        logger.warning("Could not remove the refused upload %s", key, exc_info=True)


def display_name(name: str | None, filename: str | None) -> str | None:
    """The name shown for an upload: the folder name sent with it, else the file name."""
    chosen = (name or filename or "").replace("\\", "/").rstrip("/").split("/")[-1].strip()
    return chosen[:255] or None


def upload_snapshot(
    session: Session,
    project: Project,
    stream: BinaryIO,
    *,
    filename: str | None,
    name: str | None,
    bucket: str,
    storage: "S3Client",
) -> dict[str, Any]:
    """Check, convert and store the upload; return the snapshot and whether it is new."""
    # Refused at once while the project is archived or in the trash (and again before the row
    # is written). The checks and the conversion take seconds: end the request's transaction
    # first, so no database connection waits idle in it meanwhile.
    guard.ensure_open_for_scans(session, project)
    session.commit()
    work = Path(tempfile.mkdtemp(prefix="upload-"))
    try:
        upload = work / "upload.zip"
        _save(stream, upload)
        try:
            archive = snapshot_archive(upload, work / "snapshot.tgz")
        except ArchiveRejected as error:
            raise UploadRejected(str(error)) from error
        existing = session.scalar(
            select(SourceSnapshot).where(
                SourceSnapshot.project_id == project.id,
                SourceSnapshot.source_kind == UPLOAD_KIND,
                SourceSnapshot.sha256 == archive.sha256,
                SourceSnapshot.status == "ready",
                # A snapshot put away (archived or in the trash) is not handed back for new use.
                SourceSnapshot.archived_at.is_(None),
                SourceSnapshot.trashed_at.is_(None),
            )
        )
        if existing is not None:
            snapshot, created = existing, False
        else:
            snapshot_id = uuid.uuid4()
            key = f"snapshots/{snapshot_id}.tgz"
            try:
                with archive.path.open("rb") as body:
                    storage.put_object(Bucket=bucket, Key=key, Body=body)
            except (BotoCoreError, ClientError) as error:
                raise StorageUnavailable() from error
            try:
                # Archived, put in the trash or deleted permanently while the upload was checked
                # (409 or 404), or not recorded for any other reason: the archive stored for it
                # would belong to no row, so it is removed before the error goes on.
                guard.ensure_open_for_scans(session, project)
                snapshot = SourceSnapshot(
                    id=snapshot_id,
                    project_id=project.id,
                    bucket=bucket,
                    object_key=key,
                    sha256=archive.sha256,
                    size_bytes=archive.size_bytes,
                    file_count=archive.file_count,
                    source_kind=UPLOAD_KIND,
                    provenance_kind=UPLOAD_PROVENANCE,
                    upload_name=display_name(name, filename) or archive.stripped_folder,
                    status="ready",
                )
                session.add(snapshot)
                session.commit()
            except BaseException:
                session.rollback()
                _remove_quietly(storage, bucket, key)
                raise
            session.refresh(snapshot)
            created = True
        item = listing_service.snapshot_items(session, [snapshot])[0]
        return {
            "snapshot": item,
            "created": created,
            "skipped_symlinks": archive.skipped_symlinks,
            "skipped_metadata": archive.skipped_metadata,
        }
    finally:
        shutil.rmtree(work, ignore_errors=True)
