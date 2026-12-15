"""No route deletes or hides a single alert, unit or finding.

Whether an alert is right or wrong is the reviewer's verdict on the review sheet; the analysis
result itself is never edited alert by alert. Data management acts on projects, snapshots and
scans only.
"""

from typing import get_args

from app.main import app
from app.workflows.data_lifecycle.router import Collection
from app.workflows.data_lifecycle.schemas import Kind

WRITES = {"POST", "PUT", "PATCH", "DELETE"}
# The review sheet: verdicts are appended, never used to remove anything.
ALLOWED_UNIT_WRITES = {("POST", "/api/v1/scans/{scan_id}/units/{unit_id}/reviews")}


def routes() -> list[tuple[str, str]]:
    """Every operation the API serves, from its own OpenAPI document (every included router)."""
    paths = app.openapi()["paths"]
    found = [(method.upper(), path) for path, operations in paths.items() for method in operations]
    assert ("POST", "/api/v1/data/actions") in found
    return found


def test_no_route_writes_a_unit_finding_or_alert_except_the_review_sheet() -> None:
    writes = {
        (method, path)
        for method, path in routes()
        if method in WRITES
        and any(part in path for part in ("unit", "finding", "alert", "assessment", "sarif"))
    }
    assert writes == ALLOWED_UNIT_WRITES


def test_nothing_is_ever_deleted_with_the_http_delete_method() -> None:
    assert [path for method, path in routes() if method == "DELETE"] == []


def test_data_management_names_only_projects_snapshots_and_scans() -> None:
    assert set(get_args(Collection)) == {"projects", "snapshots", "scans"}
    assert set(get_args(Kind)) == {"project", "snapshot", "scan"}
