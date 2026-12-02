"""The opt-in constant-scope version of rules G2 and G8 (constant-scope-v1).

Decisions are made by the real adjudication on code samples written for these tests (the helper of
test_filter_assumptions.py); `rescope` is the step the pipeline runs after `adjudicate` when the
member's config names the key. It only ever takes a unit out of the filtered list.
"""

import copy
from typing import Any

import pytest

from app.triage import adjudicate as adj
from app.triage import constant_scope as cs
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
    "    subprocess.Popen([sys.executable], stdin=subprocess.PIPE)\n"  # 7: program from stdin
    '    subprocess.run(["make", "dist"], cwd=build_dir)\n'  # 8: task runner, cwd at run time
    '    subprocess.run([sys.executable, "-m", "pip", "show", "x"])\n'  # 9: interpreter, -m
)


def _decisions() -> dict[int, dict[str, Any]]:
    return _decide(BODY)


def _rescope(decisions: dict[int, dict[str, Any]], **keys: Any) -> dict[int, dict[str, Any]]:
    lines = list(decisions)
    out = cs.rescope([decisions[line] for line in lines], scope="exec-forms-v1", **keys)
    return dict(zip(lines, out, strict=True))


def _dispositions(decisions: dict[int, dict[str, Any]]) -> dict[int, str]:
    return {line: d["disposition"] for line, d in decisions.items()}


def test_control_filters_every_constant_command():
    assert _dispositions(_decisions()) == {
        2: "filtered",
        3: "filtered",
        4: "filtered",
        5: "filtered",
        6: "review",
        7: "filtered",
        8: "filtered",
        9: "filtered",
    }


def test_indirect_execution_is_no_longer_filtered_and_nothing_else_changes():
    decisions = _decisions()
    before = copy.deepcopy(decisions)
    after = _rescope(decisions)
    assert decisions == before  # the input is not modified
    assert {line for line in after if after[line] != before[line]} == {2, 7, 8}
    for line in (2, 7, 8):
        decision = after[line]
        record = decision["adjudication"]
        assert decision["disposition"] == "review"
        assert record["status"] == "kept" and record["rules"] == []
        assert record["kept_because"] == [cs.TARGET_NOT_IN_EVIDENCE]
        # The reasons G8 had refuted are open again; the proof stays with the record.
        assert {r["status"] for r in record["reasons"]} == {"open"}
        assert {r["kept_because"] for r in record["reasons"]} == {cs.TARGET_NOT_IN_EVIDENCE}
        scope = record["examined"]["constant_scope"]
        assert scope["version"] == cs.SCOPE_VERSION
        assert scope["state"] == fa.NOT_ENOUGH_EVIDENCE
        assert scope["evidence"] == before[line]["adjudication"]["evidence"]
        assert record["evidence"] == []
        assert "assumptions" not in record and "evidence_record" not in record
        assert decision["candidate"] == before[line]["candidate"]
        assert decision["priority"] == before[line]["priority"]


def test_synthetic_negatives_stay_filtered_and_unchanged():
    decisions = _decisions()
    after = _rescope(decisions)
    for line in (3, 4, 5, 9):  # absolute program, PATH, builtin string, interpreter -m
        assert after[line] == decisions[line]


def test_no_unit_is_ever_filtered_by_the_step():
    decisions = _decisions()
    for keys in ({}, {"record": er.RECORD_VERSION}):
        after = _rescope(decisions, **keys)
        for line in after:
            if decisions[line]["disposition"] != "filtered":
                assert after[line] == decisions[line]


def test_with_the_record_the_changed_decisions_say_what_changed_them():
    decisions = _decisions()
    scoped = _rescope(decisions, record=er.RECORD_VERSION)
    for line in (2, 7, 8):
        stored = scoped[line]["adjudication"]["evidence_record"]
        assert stored["state"] == fa.NOT_ENOUGH_EVIDENCE
        assert stored["filtered"] is False and stored["decided_by"] == cs.SCOPE_VERSION
    # The pipeline then attaches the record to every other decision and keeps these.
    lines = list(scoped)
    final = dict(
        zip(
            lines,
            er.attach_records([scoped[n] for n in lines], record=er.RECORD_VERSION),
            strict=True,
        )
    )
    assert {line: d["adjudication"]["evidence_record"]["state"] for line, d in final.items()} == {
        2: fa.NOT_ENOUGH_EVIDENCE,
        3: fa.SAFE_ON_EVIDENCE,
        4: fa.CONDITIONAL,
        5: fa.SAFE_ON_EVIDENCE,
        6: None,
        7: fa.NOT_ENOUGH_EVIDENCE,
        8: fa.NOT_ENOUGH_EVIDENCE,
        9: fa.CONDITIONAL,
    }
    for line in (2, 7, 8):
        assert final[line] == scoped[line]


def test_rules_other_than_g2_and_g8_are_not_rescoped():
    decisions = _decide(
        'def run():\n    cmd = ["npm", "run", "build"]\n    subprocess.run(cmd)\n', joern=True
    )
    assert decisions[3]["adjudication"]["rules"] == [adj.CONSTANT_ORIGIN]
    after = cs.rescope(list(decisions.values()), scope="exec-forms-v1")
    assert after == list(decisions.values())


@pytest.mark.parametrize(
    ("keys", "message"),
    [
        ({"scope": "other"}, "constant scope"),
        ({"scope": "exec-forms-v1", "record": "other"}, "assumption record"),
    ],
)
def test_unknown_keys_are_refused(keys: dict[str, Any], message: str):
    with pytest.raises(ValueError, match=message):
        cs.rescope([], **keys)
