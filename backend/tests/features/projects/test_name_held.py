"""A new project may not take the name of a project that is archived or in the trash.

Research scripts find their project with `GET /projects?q=<name>&limit=1` and create it when
nothing is found. Archived and trashed projects are hidden from that list, so the script would
silently start a second, unprotected project of the same name. Creating it is refused instead
(409), naming the project that holds the name and how to bring it back.
"""

from typing import Any

from fastapi.testclient import TestClient

API = "/api/v1"


def create(client: TestClient, name: str) -> Any:
    return client.post(f"{API}/projects", json={"name": name})


def find_or_create(client: TestClient, name: str) -> Any:
    """What experiments/evaluation/collect_report.py does to find its project."""
    found = client.get(f"{API}/projects", params={"q": name, "limit": 1}).json()["items"]
    return str(found[0]["id"]) if found else create(client, name)


def test_the_name_of_an_archived_or_trashed_project_is_not_taken_again(
    client: TestClient,
) -> None:
    name = "Đánh giá CWE-78 JS"
    first = create(client, name)
    assert first.status_code == 201
    ident = first.json()["id"]
    for action, back, wording in (
        ("archive", "unarchive", "đang được lưu trữ"),
        ("trash", "restore", "đang ở Thùng rác"),
    ):
        assert client.post(f"{API}/data/projects/{ident}/{action}").status_code == 200
        response = find_or_create(client, name)
        assert not isinstance(response, str) and response.status_code == 409
        detail = response.json()["detail"]
        assert f"Đã có dự án «{name}» ({ident}) {wording}" in detail
        assert f"/api/v1/data/projects/{ident}/{back}" in detail
        # The comparison ignores case and surrounding spaces.
        assert create(client, f"  {name.upper()} ").status_code == 409
        assert client.post(f"{API}/data/projects/{ident}/{back}").status_code == 200
        assert find_or_create(client, name) == ident

    listed = client.get(f"{API}/projects", params={"limit": 100}).json()
    assert listed["total"] == 1


def test_names_of_projects_in_use_may_still_repeat(client: TestClient) -> None:
    assert create(client, "Thử").status_code == 201
    assert create(client, "Thử").status_code == 201
