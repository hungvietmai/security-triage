"""Project persistence. Functions take a Session and never touch HTTP concerns."""

import unicodedata
from typing import Any

from sqlalchemy import ColumnElement, SQLColumnExpression, or_, select
from sqlalchemy.orm import Session

from app.core.filtering import apply_search
from app.core.lifecycle import State, shown
from app.core.pagination import PageParams, PageResult, paginate
from app.core.sorting import Sort, apply_sort
from app.features.projects.exceptions import ProjectNameHeld
from app.features.projects.models import Project
from app.features.projects.schemas import ProjectCreate

# API sort field -> column. The single source for which fields `?sort=` accepts.
SORT_COLUMNS: dict[str, SQLColumnExpression[Any]] = {
    "created_at": Project.created_at,
    "name": Project.name,
}


NAME_ARCHIVED = (
    "Đã có dự án «{name}» ({id}) đang được lưu trữ. Bỏ lưu trữ nó (trang Dự án, bộ lọc Lưu trữ; "
    "hoặc POST /api/v1/data/projects/{id}/unarchive) thay vì tạo một dự án trùng tên, hoặc đặt "
    "tên khác."
)
NAME_TRASHED = (
    "Đã có dự án «{name}» ({id}) đang ở Thùng rác. Khôi phục nó (trang Thùng rác; hoặc "
    "POST /api/v1/data/projects/{id}/restore) thay vì tạo một dự án trùng tên, hoặc đặt tên khác."
)


def _same_name(name: str) -> str:
    return unicodedata.normalize("NFC", name).strip().casefold()


def name_holder(session: Session, name: str) -> Project | None:
    """An archived or trashed project with this name (case, Unicode form and outer spaces
    ignored), a trashed one first. Compared in Python: SQLite's lower() folds ASCII only."""
    wanted = _same_name(name)
    put_away = session.scalars(
        select(Project)
        .where(or_(Project.archived_at.is_not(None), Project.trashed_at.is_not(None)))
        .order_by(Project.trashed_at.is_(None), Project.created_at, Project.id)
    )
    return next((project for project in put_away if _same_name(project.name) == wanted), None)


def create_project(session: Session, data: ProjectCreate) -> Project:
    """A new project. Its name may repeat a project in use, but not one put away: a script
    that finds its project by name (`GET /projects?q=`) does not see archived and trashed ones,
    and would otherwise start a second, unprotected project in its place."""
    holder = name_holder(session, data.name)
    if holder is not None:
        message = NAME_TRASHED if holder.trashed_at is not None else NAME_ARCHIVED
        raise ProjectNameHeld(message.format(name=holder.name, id=holder.id))
    project = Project(**data.model_dump())
    session.add(project)
    session.commit()
    session.refresh(project)
    return project


def list_projects(
    session: Session,
    *,
    page: PageParams,
    sort: Sort,
    search: str | None = None,
    state: State = "active",
    include_archived: bool = False,
) -> PageResult[Project]:
    """`active`: projects in use (and archived ones with `include_archived`); `archived`: only
    archived ones; `trashed`: only those in the trash."""
    condition: ColumnElement[bool]
    if state == "trashed":
        condition = Project.trashed_at.is_not(None)
    elif state == "archived":
        condition = Project.archived_at.is_not(None) & Project.trashed_at.is_(None)
    else:
        condition = shown(Project, include_archived=include_archived)
    statement = apply_search(
        select(Project).where(condition), search, Project.name, Project.description
    )
    statement = apply_sort(statement, sort, SORT_COLUMNS, tiebreaker=Project.id)
    return paginate(session, statement, page)
