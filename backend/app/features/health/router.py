from fastapi import APIRouter, Response, status

from app.core.database import SessionDep
from app.features.health import service
from app.features.health.schemas import Liveness, Readiness

router = APIRouter(prefix="/health", tags=["health"])


@router.get("/live")
def liveness() -> Liveness:
    return Liveness()


@router.get(
    "/ready",
    responses={503: {"model": Readiness, "description": "A dependency of the API is unavailable"}},
)
def readiness(session: SessionDep, response: Response) -> Readiness:
    """PostgreSQL, Redis, storage and the scan workers with their tools.

    503 when the API itself cannot serve; a missing scan worker gives status `degraded` with
    200, since the API still answers (the container healthcheck reads this endpoint).
    """
    result = service.readiness(session)
    if not service.api_dependencies_ok(result):
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return result
