"""The stored evidence record of a decision (assumption-record-v1).

Decisions are made by the real adjudication on code samples written for these tests (the helper of
test_filter_assumptions.py). `attach_records` adds one block per decision and changes nothing else;
the state it stores is the read-time derivation's.
"""

import copy
import json
from typing import Any

import pytest

from app.scanners import profile as scanner_profile
from app.scanners.profile import ProfileError
from app.triage import evidence_record as er
from app.triage import filter_assumptions as fa
from tests.triage.test_filter_assumptions import _decide

BODY = (
    "def run(tag, build_dir):\n"
    '    subprocess.run(["npm", "run", "build"])\n'  # 2: task runner
    '    subprocess.run(["/usr/bin/uname", "-a"])\n'  # 3: absolute program
    '    subprocess.run(["git", "status"], cwd=build_dir)\n'  # 4: PATH, cwd at run time
    '    os.system("echo done")\n'  # 5: builtin string (G2)
    '    subprocess.run(["git", "tag", tag])\n'  # 6: not proven: kept
)


def _records() -> tuple[dict[int, dict[str, Any]], dict[int, dict[str, Any]]]:
    decisions = _decide(BODY)
    lines = list(decisions)
    after = er.attach_records([decisions[line] for line in lines], record=er.RECORD_VERSION)
    return decisions, dict(zip(lines, after, strict=True))


def test_each_decision_stores_the_state_the_derivation_reads():
    decisions, after = _records()
    stored = {line: d["adjudication"]["evidence_record"] for line, d in after.items()}
    assert {line: r["state"] for line, r in stored.items()} == {
        2: fa.NOT_ENOUGH_EVIDENCE,
        3: fa.SAFE_ON_EVIDENCE,
        4: fa.CONDITIONAL,
        5: fa.SAFE_ON_EVIDENCE,
        6: None,
    }
    for line, record in stored.items():
        derived = fa.derive(
            decisions[line]["adjudication"], disposition=decisions[line]["disposition"]
        )
        assert record["version"] == er.RECORD_VERSION
        assert record["derivation"] == fa.VERSION
        assert record["filtered"] is (decisions[line]["disposition"] == "filtered")
        assert record["decided_by"] is None and record["threat_model"] is None
        for key in ("rules", "evidence", "weakness_scope", "validity_scope", "assumptions", "gaps"):
            assert record[key] == derived[key]
    json.dumps(after)  # stored as JSON


def test_only_the_record_is_added_and_the_input_is_not_changed():
    decisions, after = _records()
    before = copy.deepcopy(decisions)
    er.attach_records(list(decisions.values()), record=er.RECORD_VERSION)
    assert decisions == before
    for line in after:
        rest = {k: v for k, v in after[line]["adjudication"].items() if k != "evidence_record"}
        assert rest == decisions[line]["adjudication"]
        assert {k: v for k, v in after[line].items() if k != "adjudication"} == {
            k: v for k, v in decisions[line].items() if k != "adjudication"
        }


def test_a_decision_that_already_has_a_record_keeps_it():
    _, after = _records()
    again = er.attach_records(list(after.values()), record=er.RECORD_VERSION)
    assert again == list(after.values())
    marked = {"disposition": "review", "adjudication": {"evidence_record": {"x": 1}}}
    assert er.attach_records([marked], record=er.RECORD_VERSION) == [marked]
    # A unit without an adjudication record (a scan written before filtering) gets none.
    assert er.attach_records([{"disposition": "review"}], record=er.RECORD_VERSION) == [
        {"disposition": "review"}
    ]


def test_an_unknown_record_version_is_refused():
    with pytest.raises(ValueError, match="assumption record"):
        er.attach_records([], record="other")


def test_profile_and_triage_name_the_same_records():
    assert scanner_profile.ASSUMPTION_RECORDS == er.ASSUMPTION_RECORDS


def test_the_loader_refuses_an_unknown_record_and_checks_nothing_without_one():
    with pytest.raises(ProfileError, match="Unknown assumption record"):
        scanner_profile._assumption_record_key({"adjudication": {"assumption_record": "other"}})
    scanner_profile._assumption_record_key(
        {"adjudication": {"assumption_record": "assumption-record-v1"}}
    )
    scanner_profile._assumption_record_key({"language": "python"})
