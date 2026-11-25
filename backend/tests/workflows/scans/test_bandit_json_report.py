"""Bandit's JSON report converted to SARIF, in the deep mode multi-cwe-v0.13 (sql-injection-v0.5).

The scan runs the real member pass and converter (`app.scanners.bandit_report`); only the Bandit
process is scripted, at the process boundary, writing what Bandit 1.9.4 writes for `--format json`.

- With the same alerts, v0.13 gives exactly the units of v0.9, whose Bandit SARIF is scripted
  directly: the comparison of the two scans finds every unit unchanged. The raw JSON is kept.
- Three outcomes of the Bandit pass read differently, in the report and in the comparison with a
  standard scan: Bandit ran and found nothing (completed, nothing missing); Bandit crashed and left
  an empty report (failed, with its exit status and last stderr line); Bandit skipped a file
  (partial, the file named).
"""

import dataclasses
import hashlib
import json
import uuid
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.features.projects.models import Project
from app.features.scans.models import Scan
from app.features.sources.models import SourceSnapshot
from app.scanners.passes import run_member_pass
from app.workflows.scans import compare
from app.workflows.scans import task as scan_task
from tests.workflows.scans.fakes import FakeStorage
from tests.workflows.scans.test_composite_scan import _never_invoked
from tests.workflows.scans.test_legacy_golden import fixed_archive
from tests.workflows.scans.test_scan_modes import LINE3, LITERAL5, STANDARD, ModeTools, _sql, _tools
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401
from tests.workflows.scans.test_sql_multitool import BANDIT_PASS, FILES, LINE4, LINE7

DEEP, MEASURED = "multi-cwe-v0.13", "multi-cwe-v0.9"
STDERR = "RuntimeError: Unable to output report using 'json' formatter: boom"


def _issue(region: dict[str, Any]) -> dict[str, Any]:
    """One B608 issue as Bandit's JSON formatter writes it (no code excerpt: no snippet)."""
    return {
        "filename": "./db.py",
        "line_number": region["startLine"],
        "line_range": [region["startLine"]],
        "col_offset": region["startColumn"] - 1,
        "end_col_offset": region["endColumn"] - 1,
        "test_id": "B608",
        "test_name": "hardcoded_sql_expressions",
        "issue_text": "Possible SQL injection vector through string-based query construction.",
        "issue_severity": "MEDIUM",
        "issue_confidence": "LOW",
        "issue_cwe": {"id": 89, "link": "https://cwe.mitre.org/data/definitions/89.html"},
        "more_info": "https://bandit.readthedocs.io/en/1.9.4/plugins/b608_hardcoded_sql_expressions.html",
    }


@dataclasses.dataclass
class FakeBandit:
    """The Bandit process of the member pass: 'alerts', 'none', 'crash' or 'skipped'."""

    outcome: str
    regions: tuple[dict[str, Any], ...] = (LINE4, LITERAL5, LINE7, LINE3)
    calls: list[list[str]] = dataclasses.field(default_factory=list)

    def __call__(self, argv, cwd, output, name, timeout, env=None):
        args = [str(item) for item in argv]
        self.calls.append(args)
        assert args[args.index("--format") + 1] == "json"
        target = Path(args[args.index("--output") + 1])
        if self.outcome == "crash":
            target.write_bytes(b"")
            (output / f"{name}.stderr.log").write_text(f"Traceback\n{STDERR}\n", encoding="utf-8")
            return {"status": "failed", "exit_code": 1, "argv": args}
        skipped = self.outcome == "skipped"
        report = {
            "errors": [{"filename": "./bad.py", "reason": "syntax error while parsing AST"}]
            if skipped
            else [],
            "generated_at": "2026-11-20T00:00:00Z",
            "metrics": {"_totals": {"loc": 7}},
            "results": [] if self.outcome == "none" else [_issue(r) for r in self.regions],
        }
        target.write_text(json.dumps(report), encoding="utf-8")
        return {"status": "completed", "exit_code": 0, "argv": args}


def _scan(
    engine: Engine,
    storage: FakeStorage,
    profile: str,
    tools: ModeTools,
    bandit: FakeBandit | None = None,
) -> str:
    """One scan of FILES; with `bandit`, the SQL member's Bandit pass is the real one."""

    def member_pass(tool: str, **kwargs: Any) -> Any:
        if tool == "bandit" and bandit is not None:
            return run_member_pass(tool, **{**kwargs, "invoke_fn": bandit})
        return tools.member_pass(tool, **kwargs)

    archive = fixed_archive(FILES)
    storage.objects[("sources", "snapshots/s.tgz")] = archive
    with Session(engine) as session:
        project = Project(name="Bandit JSON")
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
    scan_task.execute_scan(
        scan_id,
        session_factory=lambda: Session(engine),
        storage=storage,  # type: ignore[arg-type]
        run_pipeline_fn=tools.pipeline,
        invoke_fn=_never_invoked,
        analyze_fn=tools.analyze,
        pass_fn=member_pass,
    )
    return str(scan_id)


@pytest.fixture
def storage(monkeypatch) -> FakeStorage:
    """One object store for the test's scans; the comparison reads stored SARIF from it."""
    store = FakeStorage()
    monkeypatch.setattr(
        compare, "object_reader", lambda bucket: lambda key: store.objects[(bucket, key)]
    )
    return store


def _bandit_step(client: TestClient, scan_id: str) -> dict[str, Any]:
    report = client.get(f"/api/v1/scans/{scan_id}/report").json()
    family = next(f for f in report["families"] if f["family"] == "sql-injection")
    row = next(r for r in family["languages"] if r["language"] == "python")
    return next(s for s in row["steps"] if s["name"] == BANDIT_PASS)


def test_with_the_same_alerts_the_json_path_gives_the_units_of_the_sarif_path(
    client: TestClient, engine, storage
):
    measured = _scan(engine, storage, MEASURED, _tools())
    bandit = FakeBandit("alerts")
    deep = _scan(engine, storage, DEEP, _tools(), bandit)
    comparison = client.get(f"/api/v1/scans/{deep}/compare/{measured}").json()
    assert comparison["scan_profile"] == DEEP and comparison["baseline_profile"] == MEASURED
    for family in comparison["families"]:
        assert family["complete"] is True, family["family"]
        assert family["scan_units"] == family["baseline_units"] == family["unchanged"]
        assert not (family["new"] or family["merged"] or family["regrouped"] or family["removed"])
    assert _sql(comparison)["scan_units"] == 5
    # Bandit was asked for JSON, under the pass's own name; that file is kept with the scan.
    ((argv),) = bandit.calls
    assert argv[argv.index("--output") + 1].endswith(f"{BANDIT_PASS}.json")
    assert any(key.endswith(f"/python/{BANDIT_PASS}.json") for _, key in storage.objects)
    with Session(engine) as session:
        step = session.get_one(Scan, uuid.UUID(deep)).config["steps"]["python"][BANDIT_PASS]
    assert step["report"] == "json-to-sarif-v1" and len(step["report_sha256"]) == 64
    assert step["status"] == "completed" and step["raw_findings"] == 4


def test_nothing_found_a_crash_and_a_skipped_file_read_differently(
    client: TestClient, engine, storage
):
    standard = _scan(engine, storage, STANDARD, _tools())
    seen = {}
    for outcome in ("none", "crash", "skipped"):
        deep = _scan(engine, storage, DEEP, _tools(), FakeBandit(outcome))
        sql = _sql(client.get(f"/api/v1/scans/{deep}/compare/{standard}").json())
        seen[outcome] = (_bandit_step(client, deep), sql)

    step, sql = seen["none"]
    assert (step["status"], step["raw_findings"]) == ("completed", 0)
    assert sql["complete"] is True and sql["missing"] == []
    assert sql["scan_units"] == sql["baseline_units"] == sql["unchanged"]

    step, sql = seen["crash"]
    assert step["status"] == "failed"
    ((missing),) = sql["missing"]
    assert sql["complete"] is False
    assert (missing["scan"], missing["step"], missing["status"]) == ("scan", BANDIT_PASS, "failed")
    assert missing["error"] == (
        f"Scanner produced an empty JSON file (bandit exit status 1): {STDERR}"
    )

    step, sql = seen["skipped"]
    assert step["status"] == "partial"
    ((missing),) = sql["missing"]
    assert sql["complete"] is False
    assert (missing["status"], missing["unanalysed_files"]) == ("partial", ["bad.py"])

    assert {outcome: step["status"] for outcome, (step, _) in seen.items()} == {
        "none": "completed",
        "crash": "failed",
        "skipped": "partial",
    }


def test_the_deep_mode_profile_differs_from_the_measured_one_only_in_bandits_report():
    root = get_settings().triage_root
    v3 = json.loads((root / "profiles/sql-injection-v0.3/python.json").read_text(encoding="utf-8"))
    v5 = json.loads((root / "profiles/sql-injection-v0.5/python.json").read_text(encoding="utf-8"))
    assert {k for k in v3.keys() | v5.keys() if v3.get(k) != v5.get(k)} == {
        "bandit",
        "config_id",
        "purpose",
    }
    assert {**v3["bandit"], "report": "json-to-sarif-v1"} == v5["bandit"]
    m9 = json.loads((root / "profiles/multi-cwe-v0.9/profile.json").read_text(encoding="utf-8"))
    m13 = json.loads((root / "profiles/multi-cwe-v0.13/profile.json").read_text(encoding="utf-8"))
    others = [
        (m["family"], m["profile_id"]) for m in m9["members"] if m["family"] != "sql-injection"
    ]
    assert [
        (m["family"], m["profile_id"]) for m in m13["members"] if m["family"] != "sql-injection"
    ] == (others)
    assert [m["profile_id"] for m in m13["members"] if m["family"] == "sql-injection"] == [
        "sql-injection-v0.5"
    ]
    for path, digest in m9["files"].items():
        if "multi-cwe-v0.9" not in path and "sql-injection-v0.3" not in path:
            assert m13["files"][path] == digest
