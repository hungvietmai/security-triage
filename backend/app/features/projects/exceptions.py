from app.core.exceptions import ConflictError, NotFoundError


class ProjectNotFound(NotFoundError):
    detail = "Project not found"


class ProjectNameHeld(ConflictError):
    """A new project would take the name of one that is archived or in the trash."""

    detail = "Một dự án đang lưu trữ hoặc ở Thùng rác đã mang tên này"
