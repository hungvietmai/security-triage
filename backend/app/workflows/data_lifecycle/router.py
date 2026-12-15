"""Data management endpoints: archive, trash, restore, permanent deletion, protection, the trash.

Only projects, snapshots and scans can be archived, trashed or deleted; nothing here (or
anywhere) deletes or hides a single alert, unit or finding: a reviewer's verdict on an alert goes
through the review sheet (`/scans/{id}/units/{unit_id}/reviews`).
"""

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query

from app.core.database import SessionDep
from app.core.exceptions import ErrorResponse
from app.core.pagination import PageParamsDep, PageResult
from app.features.projects.dependencies import ProjectDep
from app.features.projects.models import Project
from app.features.projects.schemas import ProjectRead
from app.workflows.data_lifecycle import actions, service
from app.workflows.data_lifecycle.exceptions import (
    ActionRefused,
    ItemNotFound,
    ProtectionLocked,
    ProtectionRemovalNotConfirmed,
)
from app.workflows.data_lifecycle.schemas import (
    Action,
    ActionRequest,
    ActionResult,
    Impact,
    ImpactRequest,
    ItemRef,
    Kind,
    ProtectionUpdate,
    SingleActionRequest,
    TrashItem,
    TrashPage,
)

router = APIRouter(tags=["data"])
Collection = Literal["projects", "snapshots", "scans"]
KIND_OF: dict[str, Kind] = {"projects": "project", "snapshots": "snapshot", "scans": "scan"}
REFUSED: dict[int | str, dict[str, Any]] = {
    404: {"model": ErrorResponse, "description": "No such record"},
    409: {
        "model": ErrorResponse,
        "description": "Refused: protected, in use or in the wrong state",
    },
}


@router.get("/data/{collection}/{item_id}/impact", response_model=Impact, responses=REFUSED)
def get_impact(
    collection: Collection,
    item_id: uuid.UUID,
    session: SessionDep,
    action: Annotated[Action, Query(description="The action to preview")] = "trash",
) -> Impact:
    """What archiving, trashing, restoring or deleting one project, snapshot or scan affects:
    snapshots, scans by state, units, assessments, evidence dossiers, raw alerts, tool runs,
    reviewer verdicts, stored SARIF and other files, source archives (and whether another
    snapshot still uses one), and what blocks the action. Changes nothing."""
    impact = actions.preview(session, action, [ItemRef(kind=KIND_OF[collection], id=item_id)])
    if not impact.items[0].found:
        raise ItemNotFound()
    return impact


@router.post("/data/impact", response_model=Impact)
def preview_selection(payload: ImpactRequest, session: SessionDep) -> Impact:
    """The impact preview of a selection (up to 200 records); a record reached twice is counted
    once in `totals`. For `purge` it returns `confirmation_text`."""
    return actions.preview(session, payload.action, payload.items)


@router.post(
    "/data/{collection}/{item_id}/{action}", response_model=ActionResult, responses=REFUSED
)
def act_on_one(
    collection: Collection,
    item_id: uuid.UUID,
    action: Action,
    session: SessionDep,
    payload: SingleActionRequest | None = None,
) -> ActionResult:
    """Archive, unarchive, trash, restore or permanently delete (`purge`) one record.

    Trash and purge refuse protected data and anything with a queued or running scan (409, with
    the reasons); purge needs a record in the trash and `confirmation` equal to the preview's
    `confirmation_text`. Archive is allowed for protected data.
    """
    result = actions.run(
        session,
        action,
        [ItemRef(kind=KIND_OF[collection], id=item_id)],
        confirmation=payload.confirmation if payload else None,
    )
    outcome = result.results[0]
    if outcome.outcome == "not_found":
        raise ItemNotFound()
    if outcome.outcome == "refused":
        raise ActionRefused(outcome.detail)
    return result


@router.post(
    "/data/actions",
    response_model=ActionResult,
    responses={
        409: {
            "model": ErrorResponse,
            "description": "`purge` of several records whose confirmation does not name the set "
            "allowed now (it changed since the preview): nothing is deleted",
        }
    },
)
def act_on_selection(payload: ActionRequest, session: SessionDep) -> ActionResult:
    """One action over a selection (up to 200 records). Allowed records are changed together;
    each refused one is reported with its reasons and left unchanged.

    `purge` of several records needs `confirmation` equal to the preview's `confirmation_text`,
    which names the allowed set by a digest; the set is computed again under the locks, and if
    it differs nothing is deleted (409)."""
    return actions.run(session, payload.action, payload.items, confirmation=payload.confirmation)


@router.get("/data/trash", response_model=TrashPage)
def list_trash(session: SessionDep, page: PageParamsDep) -> TrashPage:
    """Projects, snapshots and scans in the trash, most recently trashed first. A record inside
    another record in the trash (`inside_trash`) is restored with it, or after it."""
    found = actions.trash_page(session, limit=page.limit, offset=page.offset)
    return TrashPage.from_result(
        PageResult(
            items=[TrashItem.model_validate(item) for item in found["items"]],
            total=found["total"],
            limit=page.limit,
            offset=page.offset,
        )
    )


@router.put(
    "/projects/{project_id}/protection",
    response_model=ProjectRead,
    responses={
        404: {"model": ErrorResponse, "description": "Project not found"},
        409: {
            "model": ErrorResponse,
            "description": "Research protection, in the trash, or a removal without "
            "`confirm_removal`",
        },
    },
)
def set_protection(project: ProjectDep, payload: ProtectionUpdate, session: SessionDep) -> Project:
    """Protect a project (`user`) or remove a user protection (null, with
    `confirm_removal: true`). A protected project and everything in it cannot be trashed or
    deleted; it can still be archived. The research protection (migration 0014, or an operator's
    `python -m scripts.protect_project`) is not changed here."""
    # The dependency loaded the project before the lock: read it again under the lock, or a
    # protection set meanwhile (by the operator command) would be overwritten unseen.
    locked = session.get_one(Project, project.id, with_for_update=True, populate_existing=True)
    if locked.protection == "research":
        raise ProtectionLocked()
    if locked.trashed_at is not None:
        raise ActionRefused("Dự án đang ở Thùng rác; khôi phục trước khi bảo vệ.")
    if payload.protection is None and locked.protection == "user" and not payload.confirm_removal:
        raise ProtectionRemovalNotConfirmed(
            f"Bỏ bảo vệ dự án «{locked.name}» cần xác nhận: sau đó dự án và mọi thứ trong nó có "
            "thể bị chuyển vào Thùng rác và xóa vĩnh viễn. Gửi lại với confirm_removal = true."
        )
    service.set_protection(locked, payload.protection, payload.reason)
    session.commit()
    session.refresh(locked)
    return locked
