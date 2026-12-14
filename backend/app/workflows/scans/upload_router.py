"""Upload a source archive into a project: a ZIP file, or a folder the browser packed as ZIP."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, Request, Response, UploadFile, status

from app.core.config import get_settings
from app.core.database import SessionDep
from app.core.exceptions import ErrorResponse
from app.core.storage import get_s3_client
from app.features.projects.dependencies import ProjectDep
from app.scanners.acquisition import MAX_ARCHIVE
from app.workflows.scans import upload_service
from app.workflows.scans.exceptions import UploadTooLarge
from app.workflows.scans.listing_schemas import SnapshotUploaded

router = APIRouter(tags=["lists"])
RESPONSES: dict[int | str, dict[str, Any]] = {
    200: {"model": SnapshotUploaded, "description": "The project already had these exact bytes"},
    404: {"model": ErrorResponse, "description": "Project not found"},
    413: {"model": ErrorResponse, "description": "The archive is larger than the limit"},
    422: {
        "description": 'The archive was rejected (`{"detail": "<reason>"}`), or the form '
        "fields are invalid (FastAPI's validation list)"
    },
    503: {"model": ErrorResponse, "description": "The object store is unavailable"},
}


# Multipart framing and the form fields around the file.
_FORM_OVERHEAD = 1024 * 1024


def _refuse_large_bodies(request: Request) -> None:
    """Refuse a body announced larger than the limit before the archive is checked or stored.

    FastAPI has already spooled the form to disk by then; the real bound on the body is Nginx's
    55 MB `client_max_body_size`, and the API port listens on 127.0.0.1 only.
    """
    length = request.headers.get("content-length")
    if length is not None and length.isdigit() and int(length) > MAX_ARCHIVE + _FORM_OVERHEAD:
        raise UploadTooLarge(f"The archive is larger than {MAX_ARCHIVE // (1024 * 1024)} MB")


@router.post(
    "/projects/{project_id}/snapshots",
    response_model=SnapshotUploaded,
    status_code=status.HTTP_201_CREATED,
    responses=RESPONSES,
    dependencies=[Depends(_refuse_large_bodies)],
)
def upload_snapshot(
    project: ProjectDep,
    session: SessionDep,
    response: Response,
    file: Annotated[UploadFile, File(description="A ZIP archive of the source code")],
    name: Annotated[
        str | None,
        Form(max_length=255, description="The folder name when the browser packed a folder"),
    ] = None,
) -> SnapshotUploaded:
    """Store a ZIP archive as a source snapshot of the project, ready to scan.

    The archive is checked before anything is stored: at most 50 MB, at most 20,000 files and
    200 MB unpacked, no absolute or `..` paths, no encrypted members; symbolic links are skipped.
    Nothing in it is executed. The same bytes uploaded again return the existing snapshot (200).
    Scan it with `POST /projects/{project_id}/scans` and the source `{"kind": "snapshot", ...}`.
    """
    settings = get_settings()
    result = upload_service.upload_snapshot(
        session,
        project,
        file.file,
        filename=file.filename,
        name=name,
        bucket=settings.s3_bucket,
        storage=get_s3_client(),
    )
    if not result["created"]:
        response.status_code = status.HTTP_200_OK
    return SnapshotUploaded.model_validate(result)
