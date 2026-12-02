from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

ServiceState = Literal["ok", "unavailable"]


class Liveness(BaseModel):
    status: Literal["ok"] = "ok"


class ReadinessChecks(BaseModel):
    postgres: ServiceState
    redis: ServiceState
    storage: ServiceState
    worker: ServiceState = Field(
        description="ok when at least one scan worker renewed its record in the last minute"
    )


class WorkerRead(BaseModel):
    """A live scan worker and the tools it found when it started (scripts.check_worker)."""

    hostname: str
    started_at: datetime | None = None
    seen_at: datetime | None = None
    tools: dict[str, str | None] = Field(
        default_factory=dict,
        description="Installed version of each analysis tool; null when the tool is missing "
        "(Joern is optional: without it the deep mode's joern-confirm step fails and rule G9 "
        "filters nothing)",
    )
    joern_profiles: list[str] = Field(
        default_factory=list,
        description="Profiles whose rule G9 asks Joern for its second source",
    )


class Readiness(BaseModel):
    status: Literal["ok", "degraded"] = Field(
        description="degraded when any check is not ok; the response is 503 only when the "
        "API's own dependencies (PostgreSQL, Redis, storage) are not, so a missing worker "
        "answers 200 with status degraded"
    )
    checks: ReadinessChecks
    workers: list[WorkerRead] = Field(default_factory=list)
