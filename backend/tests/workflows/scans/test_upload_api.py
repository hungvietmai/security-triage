"""Uploading a ZIP archive (a file, or a folder the browser packed) as a source snapshot.

The upload is hostile input: unsafe members are refused before anything is stored, a symbolic link
is never extracted, sizes are checked while reading. A stored upload has the format of every
snapshot, so the worker scans it unchanged: upload -> scan with the source kind `snapshot` -> units.
"""

import io
import os
import stat
import uuid
import zipfile
import zlib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.features.sources.models import SourceSnapshot
from app.workflows.scans import task as scan_task
from app.workflows.scans import upload_archive, upload_router
from app.workflows.scans.snapshots import prepare_snapshot
from tests.workflows.scans.fakes import PYTHON_SOURCE, FakeStorage, fake_pipeline


@pytest.fixture
def storage(monkeypatch: pytest.MonkeyPatch) -> FakeStorage:
    fake = FakeStorage()
    monkeypatch.setattr(upload_router, "get_s3_client", lambda: fake)
    return fake


@pytest.fixture
def project_id(client: TestClient) -> str:
    response = client.post("/api/v1/projects", json={"name": "Uploads"})
    assert response.status_code == 201
    return str(response.json()["id"])


def _zip(files: Mapping[str, bytes | str], *, links: dict[str, str] | None = None) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
        for name, data in files.items():
            bundle.writestr(name, data)
        for name, target in (links or {}).items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            bundle.writestr(info, target)
    return buffer.getvalue()


def _upload(
    client: TestClient, project_id: str, data: bytes, *, filename: str = "src.zip", **form: str
) -> Any:
    return client.post(
        f"/api/v1/projects/{project_id}/snapshots",
        files={"file": (filename, data, "application/zip")},
        data=form,
    )


def test_an_uploaded_folder_is_stored_as_a_ready_snapshot_with_its_own_root(
    client: TestClient, engine: Engine, project_id: str, storage: FakeStorage
) -> None:
    data = _zip({"proj/app.py": PYTHON_SOURCE, "proj/lib/util.py": "x = 1\n"})
    response = _upload(client, project_id, data, filename="blob", name="proj")
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["created"] is True and body["skipped_symlinks"] == 0
    snapshot = body["snapshot"]
    assert snapshot["source_kind"] == "upload"
    assert snapshot["provenance_kind"] == "user_upload"
    assert snapshot["upload_name"] == "proj"
    assert snapshot["status"] == "ready" and snapshot["file_count"] == 2
    assert snapshot["scan_count"] == 0 and snapshot["latest_scan"] is None
    with Session(engine) as session:
        stored = session.get_one(SourceSnapshot, uuid.UUID(snapshot["id"]))
        assert stored.source_coordinate is None
        key = stored.object_key
    assert (stored.bucket, key) in storage.objects
    listed = client.get(f"/api/v1/projects/{project_id}/snapshots").json()
    assert [item["id"] for item in listed["items"]] == [snapshot["id"]]


def test_the_stored_archive_unpacks_with_the_pinned_reader(
    client: TestClient, engine: Engine, project_id: str, storage: FakeStorage, tmp_path: Path
) -> None:
    data = _zip({"proj/app.py": PYTHON_SOURCE, "proj/lib/util.py": "x = 1\n"})
    snapshot_id = _upload(client, project_id, data).json()["snapshot"]["id"]
    with Session(engine) as session:
        snapshot = session.get_one(SourceSnapshot, uuid.UUID(snapshot_id))
        source, files = prepare_snapshot(snapshot, storage=storage, work=tmp_path)  # type: ignore[arg-type]
    assert files == ["app.py", "lib/util.py"]  # the common folder "proj" was dropped
    assert (source / "app.py").read_bytes() == PYTHON_SOURCE.encode()


def test_the_same_bytes_return_the_existing_snapshot(
    client: TestClient, project_id: str, storage: FakeStorage
) -> None:
    data = _zip({"a.py": "print(1)\n"})
    first = _upload(client, project_id, data)
    again = _upload(client, project_id, data, filename="renamed.zip")
    assert (first.status_code, again.status_code) == (201, 200)
    assert again.json()["created"] is False
    assert again.json()["snapshot"]["id"] == first.json()["snapshot"]["id"]
    assert len(storage.objects) == 1


def test_an_uploaded_snapshot_is_scanned_end_to_end(
    client: TestClient,
    engine: Engine,
    project_id: str,
    storage: FakeStorage,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[str] = []
    monkeypatch.setattr(scan_task.run_scan, "delay", sent.append)
    snapshot_id = _upload(client, project_id, _zip({"app/app.py": PYTHON_SOURCE})).json()[
        "snapshot"
    ]["id"]
    created = client.post(
        f"/api/v1/projects/{project_id}/scans",
        # The fake pipeline stands in for the command-injection-v0.1 tools: name that profile.
        json={
            "source": {"kind": "snapshot", "snapshot_id": snapshot_id},
            "profile": "command-injection-v0.1",
        },
    )
    assert created.status_code == 202, created.text
    scan_id = created.json()["scan_id"]
    assert created.json()["snapshot_id"] == snapshot_id and sent == [scan_id]

    def no_download(*_: Any, **__: Any) -> bytes:
        raise AssertionError("an uploaded snapshot is never downloaded")

    outcome = scan_task.execute_scan(
        uuid.UUID(scan_id),
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=fake_pipeline(),
        fetch=no_download,
    )
    assert outcome == "completed"
    scan = client.get(f"/api/v1/scans/{scan_id}").json()
    assert scan["status"] == "completed"
    assert scan["snapshot"]["source_kind"] == "upload"
    units = client.get(f"/api/v1/scans/{scan_id}/units").json()["items"]
    assert units and {unit["path"] for unit in units} == {"app.py"}
    listed = client.get(f"/api/v1/projects/{project_id}/snapshots").json()["items"][0]
    assert listed["scan_count"] == 1 and listed["latest_scan"]["id"] == scan_id


def test_a_snapshot_of_another_project_or_unknown_is_refused(
    client: TestClient, project_id: str, storage: FakeStorage
) -> None:
    snapshot_id = _upload(client, project_id, _zip({"a.py": "1\n"})).json()["snapshot"]["id"]
    other = client.post("/api/v1/projects", json={"name": "Other"}).json()["id"]
    for target, snapshot in ((other, snapshot_id), (project_id, str(uuid.uuid4()))):
        response = client.post(
            f"/api/v1/projects/{target}/scans",
            json={"source": {"kind": "snapshot", "snapshot_id": snapshot}},
        )
        assert response.status_code == 404
        assert response.json() == {"detail": "Source snapshot not found in this project"}


@pytest.mark.parametrize(
    ("files", "message"),
    [
        ({"../evil.py": "x"}, "leaves the archive folder"),
        ({"a/../../evil.py": "x"}, "leaves the archive folder"),
        ({"/etc/passwd": "x"}, "Absolute path"),
        ({"C:/Windows/x.py": "x"}, "Absolute path"),
        ({"a\\..\\..\\evil.py": "x"}, "leaves the archive folder"),
        ({"a\x01b.py": "x"}, "Unsupported file name"),
        ({"a.py": "1", "A/../a.py": "2"}, "leaves the archive folder"),
        ({"x.py": "1", "x.py/y.py": "2"}, "share the name"),
        ({}, "contains no files"),
    ],
)
def test_unsafe_archives_are_refused_and_nothing_is_stored(
    client: TestClient,
    project_id: str,
    storage: FakeStorage,
    files: dict[str, str],
    message: str,
) -> None:
    response = _upload(client, project_id, _zip(files))
    assert response.status_code == 422, response.text
    assert message in response.json()["detail"]
    assert storage.objects == {}
    assert client.get(f"/api/v1/projects/{project_id}/snapshots").json()["total"] == 0


def test_a_file_that_is_not_a_zip_is_refused(
    client: TestClient, project_id: str, storage: FakeStorage
) -> None:
    response = _upload(client, project_id, b"just text")
    assert response.status_code == 422
    assert response.json() == {"detail": "The file is not a ZIP archive"}


def test_symbolic_links_are_skipped_never_extracted(
    client: TestClient, engine: Engine, project_id: str, storage: FakeStorage, tmp_path: Path
) -> None:
    data = _zip({"p/a.py": "1\n"}, links={"p/link": "/etc/passwd", "p/inner": "a.py"})
    body = _upload(client, project_id, data).json()
    assert body["skipped_symlinks"] == 2 and body["snapshot"]["file_count"] == 1
    with Session(engine) as session:
        snapshot = session.get_one(SourceSnapshot, uuid.UUID(body["snapshot"]["id"]))
        _, files = prepare_snapshot(snapshot, storage=storage, work=tmp_path)  # type: ignore[arg-type]
    assert files == ["a.py"]


def test_limits_on_files_and_unpacked_size(
    client: TestClient, project_id: str, storage: FakeStorage, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(upload_archive, "MAX_FILES", 2)
    many = _upload(client, project_id, _zip({"a.py": "1", "b.py": "2", "c.py": "3"}))
    assert many.status_code == 422 and "more than 2 files" in many.json()["detail"]
    monkeypatch.setattr(upload_archive, "MAX_FILES", 20_000)
    monkeypatch.setattr(upload_archive, "MAX_UNPACKED", 1024 * 1024)
    # One megabyte and a bit of zeros compresses to a few kilobytes: a small "ZIP bomb".
    bomb = _upload(client, project_id, _zip({"zeros.txt": b"\0" * (1024 * 1024 + 1)}))
    assert bomb.status_code == 422 and "unpacks to more than" in bomb.json()["detail"]
    assert storage.objects == {}


def _patch_sizes(data: bytes, size: int, crc: int | None = None) -> bytes:
    """Rewrite the declared uncompressed size (and CRC) of the first member, in both headers."""
    out = bytearray(data)
    local = out.find(b"PK\x03\x04")
    central = out.find(b"PK\x01\x02")
    out[local + 22 : local + 26] = size.to_bytes(4, "little")
    out[central + 24 : central + 28] = size.to_bytes(4, "little")
    if crc is not None:
        out[local + 14 : local + 18] = crc.to_bytes(4, "little")
        out[central + 16 : central + 20] = crc.to_bytes(4, "little")
    return bytes(out)


def _stored_zip(name: str, data: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as bundle:
        bundle.writestr(name, data)
    return buffer.getvalue()


def test_a_member_whose_declared_size_lies_is_refused_never_a_500(
    client: TestClient, project_id: str, storage: FakeStorage, tmp_path: Path
) -> None:
    """Declared sizes of a hostile ZIP are not trusted, whichever way they lie."""
    # Declares 10 bytes, holds 100: zipfile stops at 10 and its CRC check fails.
    larger = _patch_sizes(_zip({"a.txt": b"A" * 100}), 10)
    # Declares 100 bytes, holds 10 stored bytes whose CRC is declared: the member ends early.
    short = _patch_sizes(_stored_zip("a.txt", b"B" * 10), 100, crc=zlib.crc32(b"B" * 10))
    for data in (larger, short):
        response = _upload(client, project_id, data)
        assert response.status_code == 422, response.text
    assert storage.objects == {}


def test_damaged_archives_are_refused_never_a_500(
    client: TestClient, project_id: str, storage: FakeStorage
) -> None:
    # Corrupt deflate data inside an otherwise well-formed ZIP.
    good = bytearray(_zip({"a.py": "print(1)\n" * 50}))
    start = good.find(b"PK\x03\x04") + 30 + len("a.py")
    good[start : start + 8] = b"\xff" * 8
    # A name that is not valid UTF-8 although the UTF-8 flag (bit 11) is set.
    bad_name = bytearray(_stored_zip("ab.py", b"x"))
    for header, flags, name in ((b"PK\x03\x04", 6, 30), (b"PK\x01\x02", 8, 46)):
        at = bad_name.find(header)
        bad_name[at + flags : at + flags + 2] = (0x800).to_bytes(2, "little")
        bad_name[at + name : at + name + 2] = b"\xff\xfe"
    for data in (bytes(good), bytes(bad_name)):
        response = _upload(client, project_id, data)
        assert response.status_code == 422, response.text
    assert storage.objects == {}


def test_long_names_and_macos_metadata(
    client: TestClient, project_id: str, storage: FakeStorage
) -> None:
    long = _upload(client, project_id, _zip({"p/" + "a" * 256 + ".py": "1"}))
    assert long.status_code == 422 and "longer than 255 bytes" in long.json()["detail"]
    finder = _zip(
        {
            "p/a.py": "1\n",
            "__MACOSX/p/._a.py": "meta",
            "p/.DS_Store": "meta",
            "p/._b.py": "meta",
        }
    )
    body = _upload(client, project_id, finder).json()
    assert body["skipped_metadata"] == 3
    assert body["snapshot"]["file_count"] == 1


def test_an_archive_that_announces_too_many_entries_is_refused_before_parsing(
    client: TestClient, project_id: str, storage: FakeStorage, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(upload_archive, "MAX_ENTRIES", 2)

    def never(*_: Any) -> None:
        raise AssertionError("the central directory must not be parsed")

    monkeypatch.setattr(upload_archive, "_plan", never)
    response = _upload(client, project_id, _zip({"a.py": "1", "b.py": "2", "c.py": "3"}))
    assert response.status_code == 422 and "files" in response.json()["detail"]


def test_a_converted_archive_over_the_limit_is_refused(
    client: TestClient, project_id: str, storage: FakeStorage, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The worker refuses a stored snapshot over MAX_ARCHIVE: such an upload is refused now."""
    data = _zip({"noise.bin": os.urandom(4096)})
    monkeypatch.setattr(upload_archive, "MAX_ARCHIVE", len(data) + 10)
    response = _upload(client, project_id, data)
    assert response.status_code == 422 and "converted" in response.json()["detail"]
    assert storage.objects == {}


def test_a_body_announced_over_the_limit_is_refused(
    client: TestClient, project_id: str, storage: FakeStorage, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.workflows.scans import upload_router

    monkeypatch.setattr(upload_router, "MAX_ARCHIVE", 10)
    monkeypatch.setattr(upload_router, "_FORM_OVERHEAD", 10)
    response = _upload(client, project_id, _zip({"a.py": "x" * 100}))
    assert response.status_code == 413
    assert storage.objects == {}


def test_the_archive_is_deterministic(tmp_path: Path) -> None:
    files = {"p/b.py": "2\n", "p/a.py": "1\n"}
    first, second = tmp_path / "1.zip", tmp_path / "2.zip"
    first.write_bytes(_zip(files))
    second.write_bytes(_zip(dict(reversed(list(files.items())))))
    one = upload_archive.snapshot_archive(first, tmp_path / "1.tgz")
    two = upload_archive.snapshot_archive(second, tmp_path / "2.tgz")
    assert one.sha256 == two.sha256 and one.stripped_folder == "p"


def test_an_upload_larger_than_the_limit_is_refused(
    client: TestClient, project_id: str, storage: FakeStorage, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.workflows.scans import upload_service

    monkeypatch.setattr(upload_service, "MAX_ARCHIVE", 100)
    response = _upload(client, project_id, _zip({"a.py": "x" * 1000}))
    assert response.status_code == 413
    assert storage.objects == {}
