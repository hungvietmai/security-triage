"""A large pair with differences known in advance: each branch of the comparison at cpython's scale.

The stored cpython scan has no second scan of its snapshot, so its comparison (with itself) only
exercises "unchanged". This pair is built for the purpose, in the database the API reads: one
snapshot, two finished single-profile scans (the path whose unit query used to cross every
assessment of the policy version), and a third scan of the same profile and versions on another
snapshot, whose assessments must not leak in.

- baseline: 618 units, one Semgrep alert each;
- scan: the same alerts, plus 150 units that each take one more Bandit alert (merged), 100
  Bandit-only units (new), and without the alerts of 18 baseline units (removed).
The comparison must give exactly these counts, list each alert once, and point every alert of a
changed unit at its own result in the scan's /report.sarif (a removed unit at the baseline's).
"""

import hashlib
import time
import uuid
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.features.findings.models import Finding
from app.features.projects.models import Project
from app.features.scans.models import Scan, ToolRun
from app.features.sources.models import SourceSnapshot
from app.features.triage.models import LocationUnit, UnitAssessment, UnitFinding

PROFILE = "command-injection-v0.5"
RECONCILER, POLICY = "reconcile-v0.1", "0.2"
BASELINE_UNITS, UNCHANGED, MERGED, NEW, REMOVED = 618, 450, 150, 100, 18


class Builder:
    def __init__(self, session: Session, snapshot: SourceSnapshot) -> None:
        self.session = session
        self.scan = Scan(
            snapshot_id=snapshot.id,
            status="completed",
            config={"profile": PROFILE},
            reconciler_version=RECONCILER,
            policy_version=POLICY,
        )
        session.add(self.scan)
        session.flush()
        self.runs = {}
        for tool in ("semgrep", "bandit"):
            run = ToolRun(scan_id=self.scan.id, tool=tool, language="python", status="completed")
            session.add(run)
            session.flush()
            self.runs[tool] = run
        self.index = {"semgrep": 0, "bandit": 0}
        self.objects: list[Any] = []

    def finding(self, tool: str, line: int) -> Finding:
        rule = "dangerous-subprocess-use" if tool == "semgrep" else "B602"
        raw_id = f"{tool}:0:{self.index[tool]}"
        finding = Finding(
            id=uuid.uuid4(),
            tool_run_id=self.runs[tool].id,
            result_index=self.index[tool],
            rule_id=rule,
            file_path=f"pkg/m{line // 100}.py",
            start_line=line,
            start_column=5,
            end_line=line,
            end_column=40,
            message="m",
            evidence={"raw_id": raw_id, "raw_result": {"ruleId": rule, "message": {"text": "m"}}},
        )
        self.index[tool] += 1
        self.objects.append(finding)
        return finding

    def unit(self, line: int, findings: list[Finding]) -> None:
        unit = LocationUnit(
            id=uuid.uuid4(),
            scan_id=self.scan.id,
            unit_key=hashlib.sha256(f"{self.scan.id}:{line}".encode()).hexdigest(),
            path=f"pkg/m{line // 100}.py",
            start_line=line,
            mapping_status="mapped",
            reconciler_version=RECONCILER,
            locator_version="sink-locator-v0",
        )
        self.objects.append(unit)
        self.objects.append(
            UnitAssessment(
                unit_id=unit.id,
                evidence={
                    "tools": sorted(
                        {
                            f.tool_run_id == self.runs["bandit"].id and "bandit" or "semgrep"
                            for f in findings
                        }
                    )
                },
                priority="P3",
                decision_id="D40_REVIEW",
                matched_conditions=[],
                reason="r",
                policy_id="command-injection-priority",
                policy_version=POLICY,
                policy_sha256="a" * 64,
                spec_sha256="b" * 64,
                rule_claims_version="c",
                rule_claims_sha256="d" * 64,
            )
        )
        for finding in findings:
            self.objects.append(
                UnitFinding(unit_id=unit.id, finding_id=finding.id, reconciler_version=RECONCILER)
            )

    def save(self) -> str:
        # Parents before children: findings and units, then assessments and links.
        order = (Finding, LocationUnit, UnitAssessment, UnitFinding)
        for kind in order:
            self.session.add_all([o for o in self.objects if isinstance(o, kind)])
            self.session.flush()
        return str(self.scan.id)


def _snapshot(session: Session, project: Project, digest: str) -> SourceSnapshot:
    snapshot = SourceSnapshot(
        project_id=project.id,
        bucket="sources",
        object_key=f"snapshots/{digest}.tgz",
        sha256=hashlib.sha256(digest.encode()).hexdigest(),
        status="ready",
    )
    session.add(snapshot)
    session.flush()
    return snapshot


def _pair(engine) -> tuple[str, str]:
    lines = [10 + 3 * n for n in range(BASELINE_UNITS)]
    with Session(engine) as session:
        project = Project(name="Large pair")
        session.add(project)
        session.flush()
        snapshot = _snapshot(session, project, "large-pair")
        baseline = Builder(session, snapshot)
        for line in lines:
            baseline.unit(line, [baseline.finding("semgrep", line)])
        baseline_id = baseline.save()
        scan = Builder(session, snapshot)
        kept = lines[: BASELINE_UNITS - REMOVED]
        for n, line in enumerate(kept):
            findings = [scan.finding("semgrep", line)]
            if n < MERGED:
                findings.append(scan.finding("bandit", line))
            scan.unit(line, findings)
        for n in range(NEW):
            line = 10_000 + 3 * n
            scan.unit(line, [scan.finding("bandit", line)])
        scan_id = scan.save()
        other = Builder(session, _snapshot(session, project, "other"))
        for line in lines:
            other.unit(line, [other.finding("semgrep", line)])
        other.save()
        session.commit()
    return scan_id, baseline_id


def _row(comparison: dict[str, Any]) -> dict[str, Any]:
    return next(f for f in comparison["families"] if f["language"] == "python")


def test_a_large_pair_gives_exactly_the_known_differences(client: TestClient, engine):
    scan_id, baseline_id = _pair(engine)
    start = time.perf_counter()
    response = client.get(f"/api/v1/scans/{scan_id}/compare/{baseline_id}")
    seconds = time.perf_counter() - start
    assert response.status_code == 200
    row = _row(response.json())
    assert (row["baseline_units"], row["scan_units"]) == (
        BASELINE_UNITS,
        BASELINE_UNITS - REMOVED + NEW,
    )
    assert row["unchanged"] == UNCHANGED == BASELINE_UNITS - REMOVED - MERGED
    assert (len(row["merged"]), len(row["new"]), len(row["removed"]), row["regrouped"]) == (
        MERGED,
        NEW,
        REMOVED,
        [],
    )
    assert row["new_alerts"] == MERGED + NEW
    assert (row["new_alerts_in_merged"], row["new_alerts_in_new_units"]) == (MERGED, NEW)
    assert row["invariant_holds"] is True
    for unit in row["merged"]:
        assert [a["in_baseline"] for a in unit["alerts"]].count(False) == 1
        assert len(unit["alerts"]) == 2 and unit["baseline_unit_key"]
    # A generous bound: the whole comparison of ~1 400 units in the test database, not a benchmark.
    assert seconds < 30


def test_every_changed_alert_points_at_its_own_sarif_result(client: TestClient, engine):
    scan_id, baseline_id = _pair(engine)
    row = _row(client.get(f"/api/v1/scans/{scan_id}/compare/{baseline_id}").json())
    exports = {
        sid: client.get(f"/api/v1/scans/{sid}/report.sarif").json()
        for sid in (scan_id, baseline_id)
    }
    checked = 0
    for group, source in (("merged", scan_id), ("new", scan_id), ("removed", baseline_id)):
        for unit in row[group]:
            for alert in unit["alerts"]:
                run = exports[source]["runs"][alert["sarif_run_index"]]
                result = run["results"][alert["sarif_result_index"]]
                region = result["locations"][0]["physicalLocation"]["region"]
                assert result["properties"]["securityTriage"]["unitKey"] == unit["unit_key"]
                assert run["tool"]["driver"]["name"] == alert["tool_pass"]
                assert (result["ruleId"], region["startLine"]) == (
                    alert["rule_id"],
                    alert["start_line"],
                )
                checked += 1
    assert checked == MERGED * 2 + NEW + REMOVED
