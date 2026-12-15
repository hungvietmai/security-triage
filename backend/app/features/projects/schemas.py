import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import ConfigDict, Field

from app.core.pagination import Page
from app.core.schemas import BlankToNone, InputSchema, ReadSchema
from app.features.projects.constants import PROJECT_DESCRIPTION_MAX, PROJECT_NAME_MAX


class ProjectCreate(InputSchema):
    name: str = Field(min_length=1, max_length=PROJECT_NAME_MAX)
    description: Annotated[str | None, Field(max_length=PROJECT_DESCRIPTION_MAX), BlankToNone] = (
        None
    )


class ProjectRead(ReadSchema):
    # The state and protection fields have defaults, but every answer carries them.
    model_config = ConfigDict(
        from_attributes=True, json_schema_serialization_defaults_required=True
    )

    id: uuid.UUID
    name: str
    description: str | None
    created_at: datetime
    archived_at: datetime | None = Field(
        default=None, description="Archived: hidden from default lists and statistics, restorable"
    )
    trashed_at: datetime | None = Field(
        default=None, description="In the trash: hidden everywhere except the trash, restorable"
    )
    protection: Literal["research", "user"] | None = Field(
        default=None,
        description="research: the thesis's experiment data (set by migration, fixed); user: set "
        "by the user. A protected project and its contents cannot be trashed or deleted",
    )
    protection_reason: str | None = None


class ProjectPage(Page[ProjectRead]):
    """One page of projects."""
