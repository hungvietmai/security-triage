"""multi-cwe-v0.29 through the scan task, the database and the API.

The experimental composite is multi-cwe-v0.26 with two Python members that run three tools each
and merge at a located call (test_python_family_members checks the members alone). Here one
snapshot is scanned with both composites; every tool is scripted at its boundary and everything
between the tools' output and the API is the real code.

What must hold: the scan completes and stores the units of five families for Python; the units
of the two new members are merged, scoped and kept as the member decides; a family whose member
did not change (CWE-78, CWE-89) stores the same units as in the scan mode; nothing is filtered
by the new members.
"""

import dataclasses
import hashlib
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.workflows.scans import task as scan_task
from tests.workflows.scans import test_python_family_members as members
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_composite_scan import _never_invoked
from tests.workflows.scans.test_families import STEP
from tests.workflows.scans.test_legacy_golden import fixed_archive
from tests.workflows.scans.test_scan_modes import (
    LINE3,
    LITERAL5,
    ModeTools,
    no_object_store,  # noqa: F401
)
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401
from tests.workflows.scans.test_sql_multitool import FILES, LINE4, LINE7

COMPOSITE, SCAN_MODE = members.COMPOSITE, members.SCAN_MODE
PATH_FAMILY, XSS_FAMILY = "path-traversal", "cross-site-scripting"
PATH_FILE, XSS_FILE, TEST_FILE = "paths.py", "views.py", "tests/test_paths.py"
SCANNED = {
    **FILES,
    PATH_FILE: members.PATH_SOURCE,
    XSS_FILE: members.XSS_SOURCE,
    TEST_FILE: members.PATH_SOURCE,
}
PATH_QUERIES = ["Security/CWE-022/PathInjection.ql", "Security/CWE-022/TarSlip.ql"]


@dataclasses.dataclass
class PythonFamilyTools(ModeTools):
    """ModeTools, plus the three passes of each new Python member."""

    def _alerts(self, name: str) -> list[Any] | None:
        tool, _, family = name.partition("-")
        if family == PATH_FAMILY:
            profile = members._member(members.PATH_MEMBER)
            found = members._path_findings(profile, PATH_FILE)
            found += members._path_findings(profile, TEST_FILE)
        elif family == XSS_FAMILY:
            found = members._xss_findings(members._member(members.XSS_MEMBER), XSS_FILE)
        else:
            return None
        picked = [finding for finding in found if finding["tool"] == tool]
        return [{**finding, "raw_id": f"{name}:0:{index}"} for index, finding in enumerate(picked)]

    def _passed(self, name: str, kwargs: dict[str, Any]) -> tuple[Any, list[Any], bool]:
        found = self._alerts(name)
        assert found is not None
        (kwargs["output"] / f"{name}.sarif").write_text('{"runs": []}\n', encoding="utf-8")
        return {**STEP, "status": "completed", "raw_findings": len(found)}, found, True

    def analyze(self, **kwargs: Any) -> tuple[Any, list[Any], bool]:
        name = kwargs["name"]
        # The scan mode's CWE-22 member (path-traversal-v0.5) uses the same pass name with its
        # own pack; only the new member runs the standard queries.
        new_path = name == f"codeql-{PATH_FAMILY}" and list(kwargs["queries"]) == PATH_QUERIES
        if new_path or name == f"codeql-{XSS_FAMILY}":
            assert kwargs["query_pack"].as_posix().endswith("qlpacks/codeql/python-queries/1.8.11")
            return self._passed(name, kwargs)
        return super().analyze(**kwargs)

    def member_pass(self, tool: str, **kwargs: Any) -> tuple[Any, list[Any], bool]:
        name = kwargs["name"]
        if self._alerts(name) is None:
            return super().member_pass(tool, **kwargs)
        assert name == f"{tool}-{name.partition('-')[2]}"
        return self._passed(name, kwargs)


@pytest.fixture
def experimental(monkeypatch: pytest.MonkeyPatch) -> Settings:
    """Settings that also name the unregistered composite, for the scan task only."""
    settings = get_settings()
    extended = settings.model_copy(
        update={
            "scan_profiles": {
                **settings.scan_profiles,
                COMPOSITE: f"profiles/{COMPOSITE}/profile.json",
            }
        }
    )
    monkeypatch.setattr(scan_task, "get_settings", lambda: extended)
    return extended


def _scan(engine: Engine, profile: str) -> str:
    storage = FakeStorage()
    archive = fixed_archive(SCANNED)
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name="Python families")
        session.add(project)
        session.flush()
        snapshot = SourceSnapshot(
            project_id=project.id,
            bucket="sources",
            object_key="snapshots/s.tgz",
            sha256=hashlib.sha256(archive).hexdigest(),
            status="ready",
        )
        session.add(snapshot)
        session.flush()
        scan = Scan(snapshot_id=snapshot.id, config={"profile": profile})
        session.add(scan)
        session.commit()
        scan_id = scan.id
    tools = PythonFamilyTools(bandit_regions=(LINE4, LITERAL5, LINE7, LINE3))
    scan_task.execute_scan(
        scan_id,
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=tools.pipeline,
        invoke_fn=_never_invoked,
        analyze_fn=tools.analyze,
        pass_fn=tools.member_pass,
    )
    return str(scan_id)


def _units(client: TestClient, scan_id: str, **query: str) -> list[dict[str, Any]]:
    response = client.get(f"/api/v1/scans/{scan_id}/units", params={"size": 100, **query})
    assert response.status_code == 200
    return list(response.json()["items"])


def _family(read: dict[str, Any], family: str) -> dict[str, Any]:
    return next(entry for entry in read["families"] if entry["family"] == family)


@pytest.mark.usefixtures("no_object_store", "experimental")
def test_the_composite_stores_five_python_families_and_the_new_members_units(
    client: TestClient, engine: Engine
):
    scan_id = _scan(engine, COMPOSITE)
    read = client.get(f"/api/v1/scans/{scan_id}").json()
    assert read["status"] == "completed"
    assert {entry["family"] for entry in read["families"]} >= {
        "command-injection",
        PATH_FAMILY,
        "sql-injection",
        XSS_FAMILY,
        "ssrf",
    }
    units = _units(client, scan_id)
    path_units = [unit for unit in units if unit["analysis_family"] == PATH_FAMILY]
    xss_units = [unit for unit in units if unit["analysis_family"] == XSS_FAMILY]
    # Three units per copy of the path source, four for the XSS source (see the member tests).
    assert sorted((unit["path"], unit["disposition"]) for unit in path_units) == sorted(
        [(PATH_FILE, "review")] * 3 + [(TEST_FILE, "out_of_scope")] * 3
    )
    assert sorted(tuple(unit["tools"]) for unit in path_units if unit["path"] == PATH_FILE) == [
        ("codeql",),
        ("codeql", "semgrep"),
        ("semgrep",),
    ]
    assert {(unit["path"], unit["disposition"]) for unit in xss_units} == {(XSS_FILE, "review")}
    assert sorted(tuple(unit["tools"]) for unit in xss_units) == [
        ("bandit", "codeql", "semgrep"),
        ("bandit", "semgrep"),
        ("codeql",),
        ("semgrep",),
    ]
    for entry, review, outside in (
        (_family(read, PATH_FAMILY), 3, 3),
        (_family(read, XSS_FAMILY), 4, 0),
    ):
        assert (entry["review"], entry["out_of_scope"], entry["filtered"]) == (review, outside, 0)
    # The merged CWE-79 unit reads back with its three alerts and the member's decision.
    merged = next(unit for unit in xss_units if len(unit["tools"]) == 3)
    detail = client.get(f"/api/v1/scans/{scan_id}/units/{merged['id']}").json()
    assert detail["decision_id"] == "K10_DETECTED_KEPT"
    assert len(detail["findings"]) == 3
    assert client.get(f"/api/v1/scans/{scan_id}/report.sarif").status_code == 200


@pytest.mark.usefixtures("no_object_store", "experimental")
def test_families_whose_member_did_not_change_store_the_scan_modes_units(
    client: TestClient, engine: Engine
):
    new, old = _scan(engine, COMPOSITE), _scan(engine, SCAN_MODE)
    unchanged = ("command-injection", "sql-injection", "ssrf")

    def kept(scan_id: str) -> dict[str, tuple[Any, ...]]:
        return {
            unit["unit_key"]: (unit["path"], tuple(unit["tools"]), unit["disposition"])
            for unit in _units(client, scan_id)
            if unit["analysis_family"] in unchanged
        }

    mine, theirs = kept(new), kept(old)
    assert mine and mine == theirs
    # The scan mode has no Python member for CWE-79 and its CWE-22 member is another profile.
    old_units = _units(client, old)
    assert not [unit for unit in old_units if unit["analysis_family"] == XSS_FAMILY]
