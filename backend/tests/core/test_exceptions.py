from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app.core.exceptions import AppError, NotFoundError, register_exception_handlers


class Conflict(AppError):
    status_code = 409
    detail = "Already exists"


def make_client() -> TestClient:
    app = FastAPI()
    register_exception_handlers(app)

    @app.get("/default")
    def default() -> None:
        raise Conflict()

    @app.get("/custom")
    def custom() -> None:
        raise NotFoundError("Scan 42 not found")

    return TestClient(app)


def test_domain_errors_use_the_class_detail_and_status():
    response = make_client().get("/default")
    assert response.status_code == 409
    assert response.json() == {"detail": "Already exists"}


def test_domain_errors_accept_a_specific_detail():
    response = make_client().get("/custom")
    assert response.status_code == 404
    assert response.json() == {"detail": "Scan 42 not found"}
    assert NotFoundError.detail == "Not found"  # the override is per instance


def test_an_unreachable_database_answers_503_in_the_error_shape():
    # Audit E, S4: PostgreSQL stopped gave a plain-text 500 the interface could not explain.
    app = FastAPI()
    register_exception_handlers(app)

    @app.get("/projects")
    def projects() -> None:
        raise OperationalError("SELECT 1", {}, Exception("connection refused"))

    response = TestClient(app).get("/projects")
    assert response.status_code == 503
    assert response.json() == {
        "detail": "The database (PostgreSQL) is unavailable; try again shortly"
    }


def test_an_unexpected_error_answers_500_in_the_error_shape():
    app = FastAPI()
    register_exception_handlers(app)

    @app.get("/boom")
    def boom() -> None:
        raise RuntimeError("bug")

    response = TestClient(app, raise_server_exceptions=False).get("/boom")
    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error; see the API log"}
