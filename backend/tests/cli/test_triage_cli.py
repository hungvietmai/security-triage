"""tools/triage_cli.py against the API: scan in a mode, compare two modes, and the files it writes.

The CLI talks HTTP; here its request function is backed by the test client, on scans stored through
the worker with the scripted tools of test_scan_modes (the standard and deep modes of one snapshot).
"""

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.workflows.scans.test_scan_modes import (  # noqa: F401
    DEEP,
    STANDARD,
    _scan,
    _tools,
    no_object_store,
)
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

ROOT = Path(__file__).resolve().parents[3]
_spec = importlib.util.spec_from_file_location("triage_cli", ROOT / "tools" / "triage_cli.py")
assert _spec is not None and _spec.loader is not None
cli = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cli)


def _client_request(client: TestClient, scans: dict[str, str] | None = None) -> Any:
    """The CLI's request function over the test client; POST /scans returns a stored scan."""

    def request(method: str, path: str, body: Any = None) -> Any:
        if method == "POST" and path.endswith("/scans") and scans is not None:
            return {"scan_id": scans[body["profile"]], "status": "queued"}
        response = client.request(method, "/api/v1" + path, json=body)
        assert response.status_code < 300, response.text
        return response.json()

    return request


@pytest.mark.usefixtures("no_object_store")
def test_compare_writes_what_the_deep_mode_adds(client: TestClient, engine, tmp_path):
    standard = _scan(engine, _tools(), STANDARD)
    deep = _scan(engine, _tools(), DEEP)
    doc = cli.compare(_client_request(client), deep, standard, tmp_path)
    stored = json.loads((tmp_path / "comparison.json").read_text(encoding="utf-8"))
    assert stored["scan_id"] == deep and doc["baseline_id"] == standard
    text = (tmp_path / "comparison.md").read_text(encoding="utf-8")
    assert "multi-cwe-v0.9 (rà sâu) với multi-cwe-v0.12 (quét thường)" in text
    assert "| CWE-89 | python | 4 → 5 | 1 | 3 | 1 | 4 | có |" in text
    assert "**Mục mới, phải rà thêm:**" in text and "`db.py:3`" in text
    merged = text.split("**Mục đã gộp thêm cảnh báo:**")[1]
    assert merged.count("bandit-sql-injection `B608`") == 3
    assert "SARIF run" in merged


def test_scan_waits_then_writes_the_report_the_sarif_and_a_summary(
    client: TestClient, engine, tmp_path
):
    deep = _scan(engine, _tools(), DEEP)
    sleeps: list[float] = []
    project = client.post("/api/v1/projects", json={"name": "CLI"}).json()["id"]
    done = cli.scan(
        _client_request(client, {DEEP: deep}),
        {"kind": "github", "owner": "o", "repo": "r", "commit": "a" * 40},
        DEEP,
        tmp_path,
        project_id=project,
        sleep=sleeps.append,
    )
    assert done["scan"]["status"] == "completed" and sleeps == []
    for name in ("scan.json", "report.json", "report.sarif", "summary.md"):
        assert (tmp_path / name).exists()
    sarif = json.loads((tmp_path / "report.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "multi-cwe-v0.9 (rà sâu)" in summary
    assert (
        "| CWE-89 | python | sql-injection-v0.3 | bandit-sql-injection, codeql-sql-injection, "
        in summary
    )
    assert cli._exit("completed", done["report"], 0) == 3
    assert cli._exit("completed", done["report"], None) == 0


def test_a_comparison_with_a_partial_step_says_which_data_is_missing():
    family = {
        "family": "sql-injection",
        "language": "python",
        "baseline_units": 4,
        "scan_units": 4,
        "unchanged": 4,
        "merged": [],
        "new": [],
        "regrouped": [],
        "removed": [],
        "new_alerts": 0,
        "new_alerts_in_merged": 0,
        "new_alerts_in_new_units": 0,
        "extra_review_items": 0,
        "invariant_holds": True,
        "complete": False,
        "missing": [
            {
                "scan": "scan",
                "step": "bandit-sql-injection",
                "status": "partial",
                "meaning": "the tool ran but did not analyse everything",
                "unanalysed_files": ["db.py"],
            }
        ],
    }
    empty = {**family, "baseline_units": 0, "scan_units": 0, "unchanged": 0, "complete": True}
    empty["missing"] = []
    # A family with no item whose only pass failed: no item to show, yet its data is missing.
    failed = {**empty, "family": "ssrf", "complete": False}
    failed["missing"] = [
        {
            "scan": "scan",
            "step": "codeql-ssrf",
            "status": "failed",
            "meaning": "the step gave no data",
            "unanalysed_files": None,
        }
    ]
    doc = {
        "scan_profile": DEEP,
        "baseline_profile": STANDARD,
        "snapshot_sha256": "0" * 64,
        "families": [family, {**empty, "language": "javascript"}, failed],
    }
    text = cli.render_comparison(doc)
    assert "| CWE-89 | python | 4 → 4 | 4 | 0 | 0 | 0 | **không** |" in text
    assert "**Thiếu dữ liệu** (lượt sau): `bandit-sql-injection` dở" in text
    assert "Tệp không phân tích được: db.py." in text
    # Empty and complete: one line, not a table row. Empty and incomplete: a row and its reason.
    assert "Không có mục ở cả hai lượt, đủ dữ liệu: CWE-89 javascript." in text
    assert "| CWE-89 | javascript |" not in text
    assert "| CWE-918 | python | 0 → 0 | 0 | 0 | 0 | 0 | **không** |" in text
    assert "**Thiếu dữ liệu** (lượt sau): `codeql-ssrf` lỗi" in text


def test_the_cli_maps_modes_to_profiles_and_rejects_a_bad_source():
    assert cli.MODES == {"standard": STANDARD, "deep": "multi-cwe-v0.13"}
    # Scans of the measured deep-review profile still read as the deep mode.
    assert cli._mode(DEEP) == "multi-cwe-v0.9 (rà sâu)"
    assert cli._parse_github("o/r@" + "b" * 40)["commit"] == "b" * 40
    try:
        cli._parse_github("o/r")
    except SystemExit as exc:
        assert "OWNER/REPO@COMMIT" in str(exc)
    else:
        raise AssertionError("a source without a commit must be refused")
