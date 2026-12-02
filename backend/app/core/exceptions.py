"""Domain errors, rendered as FastAPI-style {"detail": ...} responses."""

import logging

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy.exc import InterfaceError, OperationalError

logger = logging.getLogger(__name__)


class ErrorResponse(BaseModel):
    """Body of every error response; matches FastAPI's own HTTPException shape."""

    detail: str


class AppError(Exception):
    status_code = status.HTTP_400_BAD_REQUEST
    detail = "Bad request"

    def __init__(self, detail: str | None = None) -> None:
        super().__init__(detail or self.detail)
        if detail is not None:
            self.detail = detail


class NotFoundError(AppError):
    status_code = status.HTTP_404_NOT_FOUND
    detail = "Not found"


class ConflictError(AppError):
    """The request clashes with current state, e.g. a duplicate or a finished scan."""

    status_code = status.HTTP_409_CONFLICT
    detail = "Conflict"


async def _app_error_handler(_: Request, error: Exception) -> JSONResponse:
    # Registered only for AppError; the check narrows the type without `assert`,
    # which `python -O` would strip.
    if not isinstance(error, AppError):
        raise error
    return JSONResponse(status_code=error.status_code, content={"detail": error.detail})


async def _database_unavailable(_: Request, error: Exception) -> JSONResponse:
    # The database cannot be reached (or dropped the connection): say so in the usual shape
    # instead of a plain-text 500, so the interface can show the real cause.
    logger.error("Database unavailable: %s", error)
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": "The database (PostgreSQL) is unavailable; try again shortly"},
    )


async def _unexpected_error(_: Request, error: Exception) -> JSONResponse:
    # Starlette logs the exception itself after this response is sent.
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Internal server error; see the API log"},
    )


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(AppError, _app_error_handler)
    app.add_exception_handler(OperationalError, _database_unavailable)
    app.add_exception_handler(InterfaceError, _database_unavailable)
    app.add_exception_handler(Exception, _unexpected_error)
