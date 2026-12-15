from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI

from app.core.config import get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging
from app.core.setup import lifespan, setup_middleware
from app.features.health.router import router as health_router
from app.features.projects.router import router as projects_router
from app.workers.celery_app import celery_app  # noqa: F401  (scan requests are sent through it)
from app.workflows.data_lifecycle.outbox import start_drainer
from app.workflows.data_lifecycle.router import router as data_router
from app.workflows.scans.assumption_router import router as assumptions_router
from app.workflows.scans.lifecycle import start_api_reconciler
from app.workflows.scans.listing_router import router as listing_router
from app.workflows.scans.policy_router import router as policy_router
from app.workflows.scans.review_router import router as review_router
from app.workflows.scans.router import router as scans_router
from app.workflows.scans.upload_router import router as upload_router

API_PREFIX = "/api/v1"


@asynccontextmanager
async def app_lifespan(app: FastAPI) -> AsyncGenerator[None]:
    # The API ends scans that can no longer finish (lifecycle), so they are bounded in time even
    # when no worker ever comes back.
    reconciler = start_api_reconciler(get_settings())
    # Object-store removals of permanent deletions that failed are retried in the background.
    drainer = start_drainer(get_settings())
    try:
        async with lifespan(app):
            yield
    finally:
        for loop in (reconciler, drainer):
            if loop is not None:
                loop.stop()


def create_app() -> FastAPI:
    configure_logging()
    app = FastAPI(
        title="Security Triage API",
        version="0.1.0",
        description=(
            "Scans a named npm package version, a GitHub commit or an uploaded archive with "
            "Semgrep, CodeQL, Bandit and "
            "ESLint (and Joern when the worker has it), merges the alerts into location units, "
            "filters only on recorded evidence and exports every original alert as SARIF. Scans "
            "run in the Celery worker; a scan ends completed, partial, failed, interrupted or "
            "cancelled."
        ),
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
        lifespan=app_lifespan,
    )
    setup_middleware(app)
    register_exception_handlers(app)

    api = APIRouter(prefix=API_PREFIX)
    api.include_router(health_router)
    api.include_router(projects_router)
    api.include_router(scans_router)
    api.include_router(assumptions_router)
    api.include_router(policy_router)
    api.include_router(listing_router)
    api.include_router(review_router)
    api.include_router(upload_router)
    api.include_router(data_router)
    app.include_router(api)
    return app


app = create_app()
