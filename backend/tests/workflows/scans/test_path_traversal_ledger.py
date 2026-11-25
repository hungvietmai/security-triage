"""Profile path-traversal-v0.4 through the API: the CWE-22 reason ledger on a whole scan.

CodeQL is scripted at the pipeline boundary with results shaped as the evidence pack writes them
(`@kind problem`, one result per sink, its sources in `relatedLocations`); the archive, persistence,
the unit read and the SARIF export are the real code. The same input scanned with
path-traversal-v0.2 must give the same units, priorities and dispositions; v0.4 adds the why.
The alerts are synthetic, so the two-flow location is a behaviour test.
"""

import json
import uuid
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import load_evidence_profile
from app.workflows.scans import task as scan_task
from app.workflows.scans.reason_ledger import LEDGER_PROFILES
from tests.workflows.scans.fakes import FakeStorage, make_archive

ROOT = Path(__file__).resolve().parents[4]
COMMIT = "5d362353550a8baa42bba34edd26e5fb86d41b60"
SOURCE = "\n".join(f"line_{n} = {n}" for n in range(1, 31)) + "\n"


def _alert(raw_id: str, rule: str, line: int, sources: list[int], snapshot: str) -> Any:
    related = [
        {
            "id": n,
            "physicalLocation": {
                "artifactLocation": {"uri": "app.py"},
                "region": {"startLine": s, "startColumn": 1, "endLine": s, "endColumn": 8},
            },
        }
        for n, s in enumerate(sources, 1)
    ]
    return {
        "raw_id": raw_id,
        "tool": "codeql",
        "snapshot_sha256": snapshot,
        "rule_id": rule,
        "reported_path": "app.py",
        "reported_region": {"startLine": line, "startColumn": 1, "endLine": line, "endColumn": 8},
        "reported_cwes": ["CWE-22"],
        "message": "flow from source",
        "sink_identity": None,
        "mapping_status": "unresolved",
        "technical_verdict": "unresolved",
        "scope_verdict": "unresolved",
        "raw_result": {"relatedLocations": related},
    }


def pipeline(status: str = "completed", stray_source: bool = False) -> Any:
    """Line 2: two sources, the evidence keeps one. Line 3: no evidence. Line 4: both kept.

    With `stray_source`, the evidence result at line 4 names a source the baseline does not.
    """

    def run(**kwargs: Any) -> PipelineResult:
        snapshot = kwargs["snapshot_sha256"]
        findings = [
            _alert("codeql:0:0", "st/cwe-22/none", 2, [10, 20], snapshot),
            _alert("codeql:0:1", "st/cwe-22/all", 2, [10], snapshot),
            _alert("codeql:0:2", "st/cwe-22/none", 3, [10], snapshot),
            _alert("codeql:0:3", "st/cwe-22/none", 4, [10, 20], snapshot),
            _alert(
                "codeql:0:4", "st/cwe-22/all", 4, [10, 30] if stray_source else [10, 20], snapshot
            ),
        ]
        step = {"status": status, "exit_code": 0, "argv": ["codeql"]}
        return PipelineResult(
            status=status,  # type: ignore[arg-type]
            steps={"codeql": step},  # type: ignore[dict-item]
            findings=findings,
            codeql_query_files=kwargs["codeql_query_sha256"],
            codeql_pack_manifest="name: security-triage/python-safety-evidence\n",
        )

    return run


@pytest.fixture
def queued(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    sent: list[str] = []
    monkeypatch.setattr(scan_task.run_scan, "delay", sent.append)
    return sent


@pytest.fixture
def storage() -> FakeStorage:
    # One store per test: the second scan of a commit reads the snapshot the first stored.
    return FakeStorage()


@pytest.fixture
def project_id(client: TestClient) -> str:
    return str(client.post("/api/v1/projects", json={"name": "Ledger"}).json()["id"])


def _scan(
    client: TestClient,
    engine: Engine,
    project_id: str,
    profile: str,
    status: str,
    store: Any,
    stray_source: bool = False,
) -> str:
    body = {
        "source": {"kind": "github", "owner": "o", "repo": "r", "commit": COMMIT},
        "profile": profile,
    }
    archive = make_archive({"app.py": SOURCE}, f"r-{COMMIT}")
    scan_id: str = client.post(f"/api/v1/projects/{project_id}/scans", json=body).json()["scan_id"]
    outcome = scan_task.execute_scan(
        uuid.UUID(scan_id),
        session_factory=lambda: Session(engine),
        storage=store,
        run_pipeline_fn=pipeline(status, stray_source),
        fetch=lambda url, limit: archive,
    )
    assert outcome == status, client.get(f"/api/v1/scans/{scan_id}").json().get("error_message")
    return scan_id


def _units(client: TestClient, scan_id: str) -> dict[int, dict[str, Any]]:
    items = client.get(f"/api/v1/scans/{scan_id}/units", params={"limit": 100}).json()["items"]
    return {
        item["start_line"]: client.get(f"/api/v1/scans/{scan_id}/units/{item['id']}").json()
        for item in items
    }


def test_v0_4_decides_as_v0_2_and_records_each_flow(
    client: TestClient,
    engine: Engine,
    project_id: str,
    queued: list[str],
    storage: FakeStorage,
) -> None:
    old = _units(
        client, _scan(client, engine, project_id, "path-traversal-v0.2", "completed", storage)
    )
    new = _units(
        client, _scan(client, engine, project_id, "path-traversal-v0.4", "completed", storage)
    )
    assert set(old) == set(new) == {2, 3, 4}
    for line in old:
        assert (old[line]["unit_key"], old[line]["priority"], old[line]["disposition"]) == (
            new[line]["unit_key"],
            new[line]["priority"],
            new[line]["disposition"],
        )
    assert {line: u["disposition"] for line, u in new.items()} == {
        2: "review",
        3: "filtered",
        4: "review",
    }
    # Two flows reach line 2; the evidence query still reports only the one from line 10.
    (entry,) = new[2]["adjudication"]["reasons"]
    assert [(f["source"]["startLine"], f["status"]) for f in entry["flows"]] == [
        (10, "open"),
        (20, "refuted"),
    ]
    assert entry["flows"][0]["evidence_raw_ids"] == ["codeql:0:1"]
    (gone,) = new[3]["adjudication"]["reasons"]
    assert (gone["status"], gone["refuted_by"]) == ("refuted", "G1_CODEQL_SAFETY_EVIDENCE")
    assert "reasons" not in old[2]["adjudication"]


def test_the_exported_sarif_gives_each_baseline_alert_its_reason(
    client: TestClient,
    engine: Engine,
    project_id: str,
    queued: list[str],
    storage: FakeStorage,
) -> None:
    scan_id = _scan(client, engine, project_id, "path-traversal-v0.4", "completed", storage)
    sarif = client.get(f"/api/v1/scans/{scan_id}/report.sarif").json()
    reasons = {
        (r["ruleId"], r["locations"][0]["physicalLocation"]["region"]["startLine"]): r[
            "properties"
        ]["securityTriage"].get("reason")
        for run in sarif["runs"]
        for r in run["results"]
    }
    assert reasons[("st/cwe-22/none", 2)]["status"] == "open"
    assert reasons[("st/cwe-22/none", 3)] == {
        "status": "refuted",
        "claimFamily": "flow",
        "refutedBy": "G1_CODEQL_SAFETY_EVIDENCE",
        "keptBecause": None,
    }
    # The evidence query's own results are evidence, not reasons.
    assert reasons[("st/cwe-22/all", 2)] is None
    # From a unit's ledger to its exported result: each raw alert names its place in report.sarif.
    kept = _units(client, scan_id)[2]
    for finding in kept["findings"]:
        result = sarif["runs"][finding["sarif_run_index"]]["results"][finding["sarif_result_index"]]
        assert result["ruleId"] == finding["rule_id"]
        assert result["properties"]["securityTriage"]["unitKey"] == kept["unit_key"]
        entry = next(
            (r for r in kept["adjudication"]["reasons"] if r["raw_id"] == finding["raw_id"]), None
        )
        exported = result["properties"]["securityTriage"].get("reason")
        assert (exported or {}).get("status") == (entry or {}).get("status")
        # The flows of the ledger are the sources CodeQL wrote in the original result.
        if entry is not None:
            sources = [
                loc["physicalLocation"]["region"]["startLine"] for loc in result["relatedLocations"]
            ]
            assert [f["source"]["startLine"] for f in entry["flows"]] == sorted(sources)


def test_a_partial_run_keeps_every_location_with_a_ledger(
    client: TestClient,
    engine: Engine,
    project_id: str,
    queued: list[str],
    storage: FakeStorage,
) -> None:
    old = _units(
        client, _scan(client, engine, project_id, "path-traversal-v0.2", "partial", storage)
    )
    scan_id = _scan(client, engine, project_id, "path-traversal-v0.4", "partial", storage)
    new = _units(client, scan_id)
    assert {u["disposition"] for u in old.values()} == {"review"}
    assert {line: (u["disposition"], u["priority"]) for line, u in new.items()} == {
        2: ("review", "U"),
        3: ("review", "U"),
        4: ("review", "U"),
    }
    for unit in new.values():
        assert unit["adjudication"]["kept_because"] == ["run_incomplete"]
        assert {r["status"] for r in unit["adjudication"]["reasons"]} == {"not_checked"}
        # Every surface says the evidence could not be used, as for v0.2's held units.
        assert unit["evidence_state"] == "unavailable"
    # v0.2 holds the alerts without a location (F10_FAMILY_NOT_RANKED); the evidence state agrees.
    assert {u["evidence_state"] for u in old.values()} == {"unavailable"}
    sarif = client.get(f"/api/v1/scans/{scan_id}/report.sarif").json()
    baseline = [
        r["properties"]["securityTriage"]
        for run in sarif["runs"]
        for r in run["results"]
        if r["ruleId"] == "st/cwe-22/none"
    ]
    assert len(baseline) == 3
    for triage in baseline:
        assert (triage["evidenceState"], triage["disposition"]) == ("unavailable", "review")
        assert triage["reason"]["status"] == "not_checked"
        assert triage["reason"]["keptBecause"] == "run_incomplete"


def test_an_evidence_source_outside_the_baseline_keeps_the_location_uncompared(
    client: TestClient,
    engine: Engine,
    project_id: str,
    queued: list[str],
    storage: FakeStorage,
) -> None:
    units = _units(
        client,
        _scan(client, engine, project_id, "path-traversal-v0.4", "completed", storage, True),
    )
    unit = units[4]
    assert (unit["disposition"], unit["priority"]) == ("review", "P1")
    assert unit["decision_id"] == "EV_KEPT_NOT_COMPARED"
    assert unit["evidence_state"] == "insufficient"
    (entry,) = unit["adjudication"]["reasons"]
    assert (entry["status"], entry["kept_because"]) == (
        "not_checked",
        "evidence_baseline_does_not_report_this_alert",
    )


def test_the_v0_4_profile_is_v0_2_with_the_declared_ledger() -> None:
    settings = get_settings()
    new = load_evidence_profile(ROOT, settings.scan_profiles["path-traversal-v0.4"])
    old = load_evidence_profile(ROOT, settings.scan_profiles["path-traversal-v0.2"])
    assert new.configs == old.configs
    assert (new.query_pack, new.baseline_rule, new.evidence_rule, new.policy_sha256) == (
        old.query_pack,
        old.baseline_rule,
        old.evidence_rule,
        old.policy_sha256,
    )
    manifest = json.loads((ROOT / settings.scan_profiles["path-traversal-v0.4"]).read_bytes())
    assert manifest["adjudication"]["reasons"] == LEDGER_PROFILES["path-traversal-v0.4"]
    assert "path-traversal-v0.2" not in LEDGER_PROFILES
