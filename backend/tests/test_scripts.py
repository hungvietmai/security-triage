"""Command-line entry points: OpenAPI export, worker preflight and the Celery smoke task."""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from app.scanners.profile import ProfileError, load_evidence_profile, load_profile
from app.workers.celery_app import ping
from scripts import check_worker, export_openapi

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = "profiles/command-injection-v0.1/profile.json"
EVIDENCE_MANIFEST = "profiles/path-traversal-v0.2/profile.json"


def test_openapi_export_is_deterministic_json_with_every_route():
    first = export_openapi.export()
    assert first == export_openapi.export()
    assert first.endswith("\n")
    spec = json.loads(first)
    assert set(spec["paths"]) == {
        "/api/v1/health/live",
        "/api/v1/health/ready",
        "/api/v1/projects",
        "/api/v1/projects/{project_id}",
        "/api/v1/projects/{project_id}/scans",
        "/api/v1/scans/{scan_id}",
        "/api/v1/scans/{scan_id}/cancel",
        "/api/v1/scans/{scan_id}/retry",
        "/api/v1/scans/{scan_id}/compare/{baseline_id}",
        "/api/v1/scans/{scan_id}/policy",
        "/api/v1/scans/{scan_id}/report",
        "/api/v1/scans/{scan_id}/report.sarif",
        "/api/v1/scans/{scan_id}/units",
        "/api/v1/scans/{scan_id}/units/{unit_id}",
        "/api/v1/scans/{scan_id}/units/{unit_id}/assumptions",
        "/api/v1/scans/{scan_id}/units/{unit_id}/dossier",
        "/api/v1/scans",
        "/api/v1/scan-profiles",
        "/api/v1/overview",
        "/api/v1/units",
        "/api/v1/projects/{project_id}/snapshots",
        "/api/v1/scans/{scan_id}/reviews",
        "/api/v1/scans/{scan_id}/units/{unit_id}/reviews",
        "/api/v1/projects/{project_id}/protection",
        "/api/v1/data/impact",
        "/api/v1/data/actions",
        "/api/v1/data/trash",
        "/api/v1/data/{collection}/{item_id}/impact",
        "/api/v1/data/{collection}/{item_id}/{action}",
    }
    assert "ErrorResponse" in spec["components"]["schemas"]


def test_openapi_export_writes_an_lf_utf8_file(tmp_path):
    target = tmp_path / "openapi.json"
    export_openapi.main([str(target)])
    content = target.read_bytes()
    assert b"\r\n" not in content
    assert content.decode("utf-8") == export_openapi.export()


def test_openapi_export_defaults_to_stdout(capsys):
    export_openapi.main([])
    assert capsys.readouterr().out == export_openapi.export()


def test_ping_task_runs_without_a_broker():
    assert ping.apply().get() == "pong"


def _fake_tool_version(calls):
    def fake(binary, expected, output, tool, steps, /, *, working_directory, invoke_fn):
        calls.append((binary, expected, tool))

    return fake


def test_check_worker_verifies_every_profile_and_scanner_versions():
    calls: list[tuple[str, str, str]] = []
    message = check_worker.check(
        ROOT, [MANIFEST, EVIDENCE_MANIFEST], tool_version_fn=_fake_tool_version(calls)
    )
    pins = check_worker.read_pins(ROOT / "tools/pins.env")
    assert calls == [
        ("semgrep", pins["SEMGREP_VERSION"], "semgrep"),
        ("codeql", pins["CODEQL_VERSION"], "codeql"),
    ]
    assert message.startswith("Worker ready: profiles command-injection-v0.1 sha256=")
    assert ", path-traversal-v0.2 sha256=" in message


def test_check_worker_checks_screening_tools_only_when_a_profile_uses_them():
    calls: list[tuple[str, str, str]] = []
    manifest = "profiles/command-injection-v0.2/profile.json"
    message = check_worker.check(ROOT, manifest, tool_version_fn=_fake_tool_version(calls))
    pins = check_worker.read_pins(ROOT / "tools/pins.env")
    assert [(tool, version) for _, version, tool in calls] == [
        ("semgrep", pins["SEMGREP_VERSION"]),
        ("codeql", pins["CODEQL_VERSION"]),
        ("bandit", pins["BANDIT_VERSION"]),
        ("eslint", pins["ESLINT_VERSION"]),
    ]
    assert message.endswith(f"bandit {pins['BANDIT_VERSION']}, eslint {pins['ESLINT_VERSION']}")
    profile = load_profile(ROOT, manifest)
    with pytest.raises(ProfileError, match="python profile bandit differs"):
        check_worker.check_pins(profile, {**pins, "BANDIT_VERSION": "0.0.0"})


def _joern_distribution(folder: Path, version: str) -> str:
    """A folder laid out as Joern's distribution: the launcher and the library that names it."""
    (folder / "lib").mkdir(parents=True)
    (folder / "lib" / f"io.joern.joern-cli-{version}.jar").write_bytes(b"")
    (folder / "joern").write_text("#!/bin/sh\n", encoding="utf-8")
    return str(folder / "joern")


def _which(binary: str | None) -> Callable[[str], str | None]:
    return lambda name: binary


def test_check_worker_checks_joern_only_for_a_profile_that_names_it(tmp_path):
    manifest = "profiles/command-injection-v0.8/profile.json"
    pinned = check_worker.read_pins(ROOT / check_worker.JOERN_PINS)["JOERN_VERSION"]
    installed = _joern_distribution(tmp_path / "pinned", pinned.removeprefix("v"))
    other = _joern_distribution(tmp_path / "other", "0.0.1")

    def check(manifest, binary):
        return check_worker.check(
            ROOT, manifest, tool_version_fn=_fake_tool_version([]), which_fn=lambda name: binary
        )

    # The worker starts without Joern: rule G9 then keeps every candidate.
    assert check(manifest, None).endswith(check_worker.JOERN_MISSING)
    assert check(manifest, installed).endswith(f"joern {pinned}")
    # What the worker publishes says the same: a missing Joern is None, never a version.
    for binary, joern in ((None, None), (installed, pinned)):
        _, found = check_worker.check_details(
            ROOT, manifest, tool_version_fn=_fake_tool_version([]), which_fn=_which(binary)
        )
        assert found["tools"]["joern"] == joern
        assert found["profiles"] == found["joern_profiles"] == ["command-injection-v0.8"]
    _, without = check_worker.check_details(
        ROOT, "profiles/command-injection-v0.7/profile.json", tool_version_fn=_fake_tool_version([])
    )
    assert without["joern_profiles"] == [] and "joern" not in without["tools"]
    with pytest.raises(ProfileError, match=f"joern version mismatch: v0.0.1 != {pinned}"):
        check(manifest, other)
    # A profile without the second source says nothing about Joern, installed or not.
    assert "joern" not in check("profiles/command-injection-v0.7/profile.json", other)
    with pytest.raises(ProfileError, match="python profile joern differs from tools/joern"):
        check_worker.check_joern(
            [load_profile(ROOT, manifest)], lambda: "v0.0.0", which_fn=lambda name: installed
        )


@pytest.mark.parametrize(
    "profile",
    [lambda: load_profile(ROOT, MANIFEST), lambda: load_evidence_profile(ROOT, EVIDENCE_MANIFEST)],
    ids=["priority", "evidence"],
)
def test_check_worker_rejects_profile_that_differs_from_pins(profile):
    pins = check_worker.read_pins(ROOT / "tools/pins.env")
    with pytest.raises(ProfileError, match="differs from tools/pins.env"):
        check_worker.check_pins(profile(), {**pins, "CODEQL_PYTHON_QUERY_PACK": "0.0.0"})


def test_check_worker_refuses_precompiled_queries_the_worker_cannot_read(tmp_path):
    # D2: CodeQL compiles again, silently, every bundled query it cannot read.
    pack = tmp_path / "qlpacks" / "codeql" / "python-queries" / "1.0.0"
    pack.mkdir(parents=True)
    for name in ("A.qlx", "B.qlx"):
        (pack / name).write_bytes(b"")
    (pack / "A.ql").write_text("select 1", encoding="utf-8")
    assert check_worker.check_precompiled_queries(tmp_path, readable=lambda path: True) == 2
    with pytest.raises(ProfileError, match="1 of 2 precompiled CodeQL queries are not readable"):
        check_worker.check_precompiled_queries(tmp_path, readable=lambda path: path.name != "B.qlx")
    # A bundle where nothing can be found (missing or unreadable folder) is refused too.
    with pytest.raises(ProfileError, match="No precompiled CodeQL queries found"):
        check_worker.check_precompiled_queries(tmp_path / "missing")


def test_worker_signals_reconcile_publish_and_withdraw(monkeypatch, tmp_path):
    from app.core import worker_registry
    from app.workers import celery_app as worker

    started: list[tuple[str, object]] = []
    published: list[dict[str, object]] = []

    class FakePublisher:
        def __init__(self, client: object, record: dict[str, object]) -> None:
            published.append(record)
            self.stopped = False

        def start(self) -> "FakePublisher":
            return self

        def stop(self) -> None:
            self.stopped = True

    monkeypatch.setattr(
        worker, "on_worker_start", lambda hostname, at, settings: started.append((hostname, at))
    )
    monkeypatch.setattr(worker_registry, "Publisher", FakePublisher)
    monkeypatch.setattr(
        worker_registry,
        "read_capabilities",
        lambda: {"tools": {"codeql": "2.23.3", "joern": None}, "profiles": ["multi-cwe-v0.26"]},
    )

    class Sender:
        hostname = "celery@worker-a"

    worker._remember_start()
    worker._on_ready(sender=Sender())
    assert started == [("celery@worker-a", worker._WorkerNode.started_at)]
    assert published[0]["tools"] == {"codeql": "2.23.3", "joern": None}
    worker._on_shutdown()
    publisher: Any = worker._WorkerNode.publisher
    assert publisher is not None and publisher.stopped

    # A reconciliation that cannot run never keeps the worker from starting.
    def broken(*_: object) -> None:
        raise RuntimeError("database down")

    monkeypatch.setattr(worker, "on_worker_start", broken)
    worker._on_ready(sender=Sender())
    assert len(published) == 2
