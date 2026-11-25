"""The evidence order of the review list, end to end: multi-cwe-v0.14 against multi-cwe-v0.13.

v0.14 is v0.13 plus `"review_order": "evidence-order-v1"`. Both scans run the same scripted
tools on the same files (test_bandit_json_report: Bandit's JSON through the real member pass and
converter):
- v0.14 lists its units in evidence order by default, each with why it has its place; v0.13
  keeps the queue order and gives the evidence order only on request;
- the units, tiers, filter decisions, run status and steps are those of v0.13: only the order
  changes;
- every page boundary is consistent (a total order), with and without filters;
- every item of the evidence order traces to its own results in /report.sarif.
"""

import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.findings.models import Finding
from app.features.scans.models import Scan, ToolRun
from app.features.triage.models import LocationUnit, UnitAssessment, UnitFinding
from app.scanners.profile import CompositeProfile, load_any_profile
from app.triage.review_order import EVIDENCE_ORDER
from app.workflows.scans import service
from app.workflows.scans import task as scan_task
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_bandit_json_report import FakeBandit, _scan
from tests.workflows.scans.test_bandit_json_report import storage as storage  # noqa: F401
from tests.workflows.scans.test_scan_modes import _tools
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

DEEP, EVIDENCE = "multi-cwe-v0.13", "multi-cwe-v0.14"


def _load(profile_id: str) -> CompositeProfile:
    settings = get_settings()
    profile = load_any_profile(settings.triage_root, settings.scan_profiles[profile_id])
    assert isinstance(profile, CompositeProfile)
    return profile


def _units(client: TestClient, scan_id: str, **params: Any) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    while True:
        page = client.get(
            f"/api/v1/scans/{scan_id}/units", params={"limit": 100, "offset": len(items), **params}
        ).json()
        items += page["items"]
        if len(items) >= page["total"]:
            return items


def _pair(engine, storage: FakeStorage) -> tuple[str, str]:
    deep = _scan(engine, storage, DEEP, _tools(), FakeBandit("alerts"))
    ours = _scan(engine, storage, EVIDENCE, _tools(), FakeBandit("alerts"))
    return deep, ours


# --- Profile --------------------------------------------------------------------------------


def test_v0_14_is_v0_13_with_the_evidence_order_only():
    ours, deep = _load(EVIDENCE), _load(DEEP)
    assert (ours.review_order, deep.review_order) == (EVIDENCE_ORDER, None)
    assert ours.composition == deep.composition
    assert [(f, m.profile_id, m.manifest_sha256) for f, m in ours.members] == [
        (f, m.profile_id, m.manifest_sha256) for f, m in deep.members
    ]
    assert scan_task.worst_case_seconds(ours) == scan_task.worst_case_seconds(deep)


def test_the_default_order_follows_each_profiles_manifest():
    settings = get_settings()
    for profile_id, manifest in settings.scan_profiles.items():
        profile = load_any_profile(settings.triage_root, manifest)
        names = getattr(profile, "review_order", None) == EVIDENCE_ORDER
        assert names == (profile_id in service.EVIDENCE_ORDER_PROFILES), profile_id


# --- Scans ----------------------------------------------------------------------------------


def test_v0_14_lists_the_units_of_v0_13_in_evidence_order(client: TestClient, engine, storage):
    deep, ours = _pair(engine, storage)
    assert client.get(f"/api/v1/scans/{deep}").json()["review_order"] == "queue"
    assert client.get(f"/api/v1/scans/{ours}").json()["review_order"] == "evidence"
    queue = _units(client, deep)
    ranked = _units(client, ours)
    assert all("review_order" not in u or u["review_order"] is None for u in queue)
    # The same units with the same decisions; only the order differs.
    fields = ("unit_key", "priority", "disposition", "decision_id", "filter_rule", "tools")

    def same(unit: dict[str, Any]) -> tuple[Any, ...]:
        return tuple(str(unit[f]) for f in fields)

    assert sorted(map(same, ranked)) == sorted(map(same, queue))
    # The queue order of v0.14 is v0.13's order, and the evidence order of v0.13 is v0.14's.
    assert [u["unit_key"] for u in _units(client, ours, order="queue")] == [
        u["unit_key"] for u in queue
    ]
    assert [u["unit_key"] for u in _units(client, deep, order="evidence")] == [
        u["unit_key"] for u in ranked
    ]
    records = [u["review_order"] for u in ranked]
    assert [r["position"] for r in records] == list(range(1, len(ranked) + 1))
    assert sorted(r["queue_position"] for r in records) == list(range(1, len(ranked) + 1))
    keys = [(-r["data_flow"], -r["call_site"], -r["tools"], r["queue_position"]) for r in records]
    assert keys == sorted(keys)
    assert all(r["version"] == EVIDENCE_ORDER and r["reason"] for r in records)
    # The Bandit-only unit outside any SQL call (line 3) comes after the located calls.
    sql = _units(client, ours, family="sql-injection")
    bandit_only = next(u for u in sql if u["start_line"] == 3)
    assert bandit_only["tools"] == ["bandit"] and not bandit_only["review_order"]["call_site"]
    located = [u["review_order"]["position"] for u in sql if u["review_order"]["call_site"]]
    assert located and max(located) < bandit_only["review_order"]["position"]


def test_run_status_steps_and_counts_do_not_depend_on_the_order(
    client: TestClient, engine, storage
):
    deep, ours = _pair(engine, storage)
    a, b = (client.get(f"/api/v1/scans/{s}").json() for s in (deep, ours))
    for key in ("status", "unit_counts", "disposition_counts"):
        assert a[key] == b[key]
    assert [(r["tool"], r["language"], r["status"]) for r in a["tool_runs"]] == [
        (r["tool"], r["language"], r["status"]) for r in b["tool_runs"]
    ]
    ra, rb = (client.get(f"/api/v1/scans/{s}/report").json() for s in (deep, ours))
    assert ra["families"] == rb["families"] and ra["stages"] == rb["stages"]


def test_every_ranked_item_traces_to_its_results_in_the_sarif_export(
    client: TestClient, engine, storage
):
    _, ours = _pair(engine, storage)
    sarif = client.get(f"/api/v1/scans/{ours}/report.sarif").json()
    for unit in _units(client, ours, family="sql-injection", disposition="review"):
        detail = client.get(f"/api/v1/scans/{ours}/units/{unit['id']}").json()
        results = [
            (run["tool"]["driver"]["name"], result)
            for run in sarif["runs"]
            for result in run["results"]
            if result["properties"]["securityTriage"]["unitKey"] == unit["unit_key"]
        ]
        assert len(results) == len(detail["findings"]) > 0
        lines = sorted(
            r["locations"][0]["physicalLocation"]["region"]["startLine"] for _, r in results
        )
        assert lines == sorted(f["start_line"] for f in detail["findings"])
        rules = {f["raw_rule_id"] or f["rule_id"] for f in detail["findings"]}
        assert {r["ruleId"] for _, r in results} <= rules | {
            f["rule_id"] for f in detail["findings"]
        }


def _add_unit(
    session: Session, scan: Scan, run: ToolRun, n: int, *, mapped: bool, flow: bool
) -> None:
    unit = LocationUnit(
        scan_id=scan.id,
        unit_key=f"{n:03d}-extra",
        path="extra.py",
        start_line=n + 1,
        mapping_status="mapped" if mapped else "unmapped",
        reconciler_version="detection-units-v3",
        locator_version="sql-call-site-v2",
        analysis_family="sql-injection",
    )
    session.add(unit)
    session.flush()
    session.add(
        UnitAssessment(
            unit_id=unit.id,
            evidence={"tools": ["codeql"]},
            priority="U",
            decision_id="K10_DETECTED_KEPT",
            matched_conditions=[],
            reason="r",
            policy_id="p",
            policy_version="0.3",
            policy_sha256="a" * 64,
            spec_sha256="b" * 64,
            rule_claims_version="c",
            rule_claims_sha256="d" * 64,
        )
    )
    flows: list[dict[str, Any]] = [{"threadFlows": [{"locations": [{}, {}]}]}] if flow else []
    finding = Finding(
        tool_run_id=run.id,
        result_index=1000 + n,
        rule_id="py/sql-injection",
        file_path="extra.py",
        start_line=n + 1,
        message="m",
        evidence={"raw_id": f"extra:0:{n}", "raw_result": {"codeFlows": flows}},
    )
    session.add(finding)
    session.flush()
    session.add(
        UnitFinding(unit_id=unit.id, finding_id=finding.id, reconciler_version="detection-units-v3")
    )


@pytest.mark.parametrize("limit", [1, 7, 25])
def test_pages_of_the_evidence_order_never_overlap(client: TestClient, engine, storage, limit):
    _, ours = _pair(engine, storage)
    with Session(engine) as session:
        scan = session.get_one(Scan, uuid.UUID(ours))
        run = session.scalars(select_run(scan)).first()
        assert run is not None
        for n in range(60):  # many ties: three signal patterns over 60 units
            _add_unit(session, scan, run, n, mapped=n % 3 == 0, flow=n % 5 == 0)
        session.commit()
    full = _units(client, ours)
    pages: list[dict[str, Any]] = []
    while True:
        page = client.get(
            f"/api/v1/scans/{ours}/units", params={"limit": limit, "offset": len(pages)}
        ).json()
        pages += page["items"]
        if not page["items"]:
            break
    assert [u["unit_key"] for u in pages] == [u["unit_key"] for u in full]
    assert len({u["unit_key"] for u in full}) == len(full) == page["total"]
    filtered = _units(client, ours, family="sql-injection", tier="U")
    keys = [
        (
            -u["review_order"]["data_flow"],
            -u["review_order"]["call_site"],
            -u["review_order"]["tools"],
        )
        for u in filtered
    ]
    assert keys == sorted(keys)


def select_run(scan: Scan) -> Select[ToolRun]:
    return select(ToolRun).where(ToolRun.scan_id == scan.id, ToolRun.tool == "codeql")
