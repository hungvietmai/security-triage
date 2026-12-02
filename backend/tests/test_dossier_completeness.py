"""The completeness checker of evidence dossiers (`scripts.dossier_completeness`)."""

import json
from typing import Any

from scripts import dossier_completeness as checker


def record(final: str, *, proposed: bool, evidence: list[dict[str, Any]], **more: Any) -> Any:
    return {
        "schema": "evidence-dossier-v1",
        "family": "command-injection",
        "language": "python",
        "sources": [{"tool": "bandit", "rule_id": "B603"}],
        "location": {"path": "app.py", "start_line": 5},
        "code_evidence": evidence,
        "conditions": [{"kind": "assumption_must_hold", "id": "program_search_path"}]
        if proposed
        else [],
        "assumptions": [{"id": "program_search_path"}] if proposed else [],
        "coverage": {"state": "complete", "steps": {"bandit": "completed"}, "file_complete": True},
        "priority": {"list_rule": "evidence-list-py-v1", "tier": "P3"},
        "decision": {
            "final": final,
            "rule_proposal": {"decision": "filter" if proposed else "keep"},
            "policy": {"code": "x"},
        },
        **more,
    }


ALERT = {"kind": "alert_region", "path": "app.py", "line": 5}
PROOF = {"kind": "constant", "path": "app.py", "line": 5}


def test_rates_are_per_group_and_per_part_and_a_missing_dossier_counts_as_absent(tmp_path, capsys):
    assessments = [
        {"unit_id": "a", "dossier": record("review", proposed=False, evidence=[ALERT])},
        {"unit_id": "b", "dossier": record("review", proposed=True, evidence=[ALERT, PROOF])},
        {"unit_id": "c", "dossier": record("filtered", proposed=True, evidence=[ALERT, PROOF])},
        # Removed with nothing but the alert's own place: the hard rule is broken, and seen.
        {"unit_id": "d", "dossier": record("filtered", proposed=True, evidence=[ALERT])},
        {"unit_id": "e", "dossier": record("review", proposed=False, evidence=[], coverage={})},
        {"unit_id": "f"},
    ]
    table = checker.completeness(assessments)
    assert set(table) == {"command-injection/python", "no-dossier/-"}
    group = table["command-injection/python"]
    assert (group["units"], group["with_dossier"], group["rule_proposals"]) == (5, 5, 3)
    assert (group["removed"], group["removed_traceable"], group["removed_with_coverage"]) == (
        2,
        1,
        2,
    )
    parts = group["parts"]
    assert parts["sources"] == {"present": 5, "rate": 1.0}
    assert parts["code_evidence"] == {"present": 4, "rate": 0.8}
    assert parts["coverage"] == {"present": 4, "rate": 0.8}
    # Empty by design where no rule proposed anything; complete over the proposals.
    assert parts["conditions"] == {"present": 3, "rate": 0.6}
    assert parts["assumptions_of_proposals"] == {"present": 3, "rate": 1.0}
    missing = table["no-dossier/-"]
    assert missing["with_dossier"] == 0
    assert all(cell["present"] == 0 for cell in missing["parts"].values())
    assert missing["parts"]["conditions_of_proposals"]["rate"] is None

    folder = tmp_path / "python"
    folder.mkdir()
    (folder / "assessments.json").write_text(json.dumps(assessments), encoding="utf-8")
    assert checker.main([str(tmp_path), "--json"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["groups"] == table and len(printed["files"]) == 1
    assert checker.main([str(folder / "assessments.json")]) == 0
    assert "command-injection/python: units 5" in capsys.readouterr().out
    assert checker.main([str(tmp_path / "nothing")]) == 2
