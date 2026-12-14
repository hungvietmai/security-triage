"""The API serves "lọc" where stored records say "gạn", and only in the application's own text.

Stored reasons keep their original words (some writers are pinned by research locks); the word is
changed where the API serves text, so old and new scans read the same. A tool's alert message or a
quote of the scanned code is never rewritten.
"""

from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.features.triage.models import UnitAssessment
from app.workflows.scans.terms import display_sarif, display_terms, display_text
from tests.workflows.scans import seed

UNITS: list[seed.UnitRow] = [("a", "filtered", None, "U"), ("b", "review", "reference", "P2")]


def test_only_the_whole_word_changes_and_its_case_is_kept() -> None:
    assert display_text("Đã gạn khỏi danh sách") == "Đã lọc khỏi danh sách"
    assert display_text("Gạn theo bằng chứng; không gạn.") == "Lọc theo bằng chứng; không lọc."
    decomposed = "đã gạn"  # "ạ" written as "a" + combining dot below
    assert display_text(decomposed) == "đã lọc"
    assert display_text("gạnh, ngạn, sgạn") == "gạnh, ngạn, sgạn"
    assert display_text("G8_CONSTANT_COMMAND") == "G8_CONSTANT_COMMAND"


def test_only_the_applications_prose_is_rewritten() -> None:
    value: dict[str, Any] = {
        "reason": "Đã gạn",
        "path": "src/gạn/app.js",
        "project_name": "Thử gạn",
        "note": "không gạn",
        "findings": [{"message": "gạn", "reason": "gạn"}],
        "message": "gạn",
        "adjudication": {"reason": "Đã gạn khỏi", "rule": "G8", "kept_because": ["gạn"]},
        "review_list": {"list": "reference", "reason": "không phải mục đã gạn"},
        "gaps": [{"id": "proof_not_stored", "statement": "Quyết định gạn nêu quy tắc"}],
        "priority": {"list_reason": "không phải mục đã gạn", "tier": "U"},
        "location": {"path": "gạn.js", "callee": "gạn"},
        "nested": [{"code_evidence": [{"text": "gạn = 1"}], "why": "không gạn"}],
        "count": 3,
        "gạn": "key kept",
    }
    assert display_terms(value) == {
        "reason": "Đã lọc",
        "path": "src/gạn/app.js",
        "project_name": "Thử gạn",
        "note": "không gạn",
        "findings": [{"message": "gạn", "reason": "gạn"}],
        "message": "gạn",
        "adjudication": {"reason": "Đã lọc khỏi", "rule": "G8", "kept_because": ["gạn"]},
        "review_list": {"list": "reference", "reason": "không phải mục đã lọc"},
        "gaps": [{"id": "proof_not_stored", "statement": "Quyết định lọc nêu quy tắc"}],
        "priority": {"list_reason": "không phải mục đã lọc", "tier": "U"},
        "location": {"path": "gạn.js", "callee": "gạn"},
        "nested": [{"code_evidence": [{"text": "gạn = 1"}], "why": "không gạn"}],
        "count": 3,
        "gạn": "key kept",
    }
    log = {
        "runs": [
            {
                "results": [
                    {
                        "message": {"text": "gạn"},
                        "suppressions": [{"justification": "Đã gạn khỏi danh sách"}],
                        "properties": {
                            "securityTriage": {
                                "reviewList": {"reason": "không phải mục đã gạn"},
                                "reason": {"status": "kept"},
                                "path": "gạn.py",
                            },
                            "tool": "gạn",
                        },
                    }
                ]
            }
        ]
    }
    result = display_sarif(log)["runs"][0]["results"][0]
    assert result["message"] == {"text": "gạn"}
    assert result["suppressions"][0]["justification"] == "Đã lọc khỏi danh sách"
    assert result["properties"] == {
        "securityTriage": {
            "reviewList": {"reason": "không phải mục đã lọc"},
            "reason": {"status": "kept"},
            "path": "gạn.py",
        },
        "tool": "gạn",
    }


def test_a_stored_scan_reads_loc_everywhere_while_the_record_keeps_gan(
    client: TestClient, engine: Engine
) -> None:
    with Session(engine) as session:
        made = seed.scan(session, seed.snapshot(session, seed.project(session)), units=UNITS)
    base = f"/api/v1/scans/{made.scan_id}"
    units = {item["unit_key"]: item for item in client.get(f"{base}/units").json()["items"]}
    assert units["a"]["reason"] == "Đã lọc khỏi danh sách rà chính: lệnh là hằng."
    assert "đã lọc theo bằng chứng" in units["b"]["review_list"]["reason"]
    detail = client.get(f"{base}/units/{made.unit_ids['a']}").json()
    assert detail["reason"].startswith("Đã lọc")
    # The alert message is the tool's own text: it keeps its words.
    assert detail["findings"][0]["message"] == "Đã gạn trong chú thích của mã: giữ nguyên"
    sarif = client.get(f"{base}/report.sarif").json()
    results = [result for run in sarif["runs"] for result in run["results"]]
    justifications = [
        suppression["justification"]
        for result in results
        for suppression in result.get("suppressions", [])
    ]
    assert justifications == ["Đã lọc khỏi danh sách rà chính: lệnh là hằng."]
    assert all(result["message"]["text"].startswith("Đã gạn") for result in results)
    assert "gạn" not in client.get(f"{base}/report").text
    with Session(engine) as session:
        stored = session.query(UnitAssessment).filter_by(disposition="filtered").one()
        assert stored.reason.startswith("Đã gạn")


def test_policy_and_dossier_404_say_what_is_missing(client: TestClient, engine: Engine) -> None:
    with Session(engine) as session:
        made = seed.scan(session, seed.snapshot(session, seed.project(session)), units=UNITS)
    base = f"/api/v1/scans/{made.scan_id}"
    policy = client.get(f"{base}/policy")
    assert policy.status_code == 404
    assert "names no safety policy" in policy.json()["detail"]
    dossier = client.get(f"{base}/units/{made.unit_ids['a']}/dossier")
    assert dossier.status_code == 404
    assert dossier.json() == policy.json()
    assert "Location unit" not in dossier.json()["detail"]
