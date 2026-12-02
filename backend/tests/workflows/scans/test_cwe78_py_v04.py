"""command-injection-py-v0.4: py-v0.3 with constant-scope-v1 and the stored evidence record,
through real scan tasks on a sample written for this test.

Only the scanners' outputs are scripted (helpers of test_evidence_record_scan.py); the locator,
reconciliation, claims, adjudication, the new steps, review scope, review lists and persistence are
real. The same input is scanned with py-v0.3: the only decisions that differ are the constant
commands whose target the proof does not contain.
"""

import copy
import hashlib

import pytest
from sqlalchemy import Engine

from app.core.config import get_settings
from app.scanners import profile as scanner_profile
from app.scanners.profile import ProfileError, load_profile
from app.triage import constant_scope as cs
from tests.workflows.scans.test_cwe78_py_both import _manifest
from tests.workflows.scans.test_evidence_record_scan import (
    FILTERED_BY_PY_V03,
    SINKS,
    register,
    run_scan,
)
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

MEMBER, OLD_MEMBER = "command-injection-py-v0.4", "command-injection-py-v0.3"
# npm run build with cwd at run time, Popen([sys.executable]) with stdin, a relative script.
CHANGED = {6, 11, 12}


def test_member_differs_from_py_v03_only_by_the_new_keys() -> None:
    root = get_settings().triage_root
    member = load_profile(root, f"profiles/{MEMBER}/profile.json")
    before = load_profile(root, f"profiles/{OLD_MEMBER}/profile.json")
    assert member.profile_id == MEMBER and list(member.configs) == ["python"]
    assert member.policy == before.policy and member.rule_claims == before.rule_claims
    assert member.semgrep_rule_ids == before.semgrep_rule_ids
    new, old = member.configs["python"], before.configs["python"]
    assert {k for k in new.keys() | old.keys() if new.get(k) != old.get(k)} == {
        "adjudication",
        "config_id",
        "purpose",
    }
    added = {k: v for k, v in new["adjudication"].items() if k not in old["adjudication"]}
    assert added == {
        "constant_scope": "exec-forms-v1",
        "assumption_record": "assumption-record-v1",
    }
    assert {k: new["adjudication"][k] for k in old["adjudication"]} == old["adjudication"]
    expected = _manifest(OLD_MEMBER)
    expected["profile_id"] = MEMBER
    expected["specification"] = f"profiles/{MEMBER}/PROFILE.md"
    expected["languages"]["python"]["config"] = f"profiles/{MEMBER}/python.json"
    for name in ("PROFILE.md", "python.json"):
        del expected["files"][f"profiles/{OLD_MEMBER}/{name}"]
        path = f"profiles/{MEMBER}/{name}"
        expected["files"][path] = hashlib.sha256((root / path).read_bytes()).hexdigest()
    assert _manifest(MEMBER) == expected
    assert MEMBER not in get_settings().scan_profiles


def test_profile_and_triage_name_the_same_scopes() -> None:
    assert scanner_profile.CONSTANT_SCOPES == cs.CONSTANT_SCOPES


@pytest.mark.parametrize(
    ("config", "origin", "message"),
    [
        ({"constant_scope": "other"}, None, "Unknown constant scope"),
        ({"constant_scope": "exec-forms-v1"}, {"proof": "const-origin-v1"}, "constant-origin"),
    ],
)
def test_the_loader_refuses_an_unknown_or_unsupported_scope(config, origin, message) -> None:
    python = {"language": "python", "adjudication": {"reasons": "per-reason-v1", **config}}
    with pytest.raises(ProfileError, match=message):
        scanner_profile._constant_scope_key(python, reasons="per-reason-v1", origin=origin)


@pytest.mark.parametrize(
    ("language", "reasons"), [("javascript", "per-reason-v1"), ("python", None)]
)
def test_the_loader_wants_per_reason_python(language, reasons) -> None:
    config = {"language": language, "adjudication": {"constant_scope": "exec-forms-v1"}}
    with pytest.raises(ProfileError, match="per-reason adjudication of Python"):
        scanner_profile._constant_scope_key(config, reasons=reasons, origin=None)


def test_without_the_key_the_loader_checks_nothing_new() -> None:
    for config in ({"language": "python"}, {"language": "javascript", "adjudication": {}}):
        scanner_profile._constant_scope_key(config, reasons=None, origin=None)


def test_only_constant_commands_with_an_unproven_target_change(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    standard_pack: None,  # noqa: F811
) -> None:
    register(monkeypatch, OLD_MEMBER, MEMBER)
    old, new = run_scan(engine, OLD_MEMBER), run_scan(engine, MEMBER)
    assert old.keys() == new.keys() == set(SINKS)
    assert {line for line, a in old.items() if a["disposition"] == "filtered"} == (
        FILTERED_BY_PY_V03
    )
    spec = hashlib.sha256(
        (get_settings().triage_root / f"profiles/{MEMBER}/PROFILE.md").read_bytes()
    ).hexdigest()
    for line in old:
        before, after = old[line], new[line]
        record = after["adjudication"]["evidence_record"]
        rest = {k: v for k, v in after["adjudication"].items() if k != "evidence_record"}
        if line in CHANGED:
            assert before["disposition"] == "filtered"
            assert after["disposition"] == "review"
            assert after["adjudication"]["kept_because"] == [cs.TARGET_NOT_IN_EVIDENCE]
            assert after["review_list"]["list"] in ("review", "reference")
            assert record["state"] == "not_enough_evidence" and record["filtered"] is False
            assert record["decided_by"] == cs.SCOPE_VERSION
        else:
            assert rest == before["adjudication"]
            assert after["disposition"] == before["disposition"]
            # Apart from the record and the hash of the member's own specification.
            ignored = {"adjudication", "spec_sha256"}
            assert {k: v for k, v in after.items() if k not in ignored} == {
                k: v for k, v in before.items() if k not in ignored
            }
            assert record["filtered"] is (before["disposition"] == "filtered")
            assert record["decided_by"] is None
        assert after["spec_sha256"] == spec
    assert new[7]["adjudication"]["evidence_record"]["state"] == "safe_on_evidence"
    assert new[9]["adjudication"]["evidence_record"]["state"] == "safe_on_evidence"
    assert new[8]["adjudication"]["evidence_record"]["state"] == "conditional"
    # Nothing is filtered that py-v0.3 keeps.
    assert all(
        new[line]["disposition"] == old[line]["disposition"]
        for line in old
        if old[line]["disposition"] != "filtered"
    )
    assert copy.deepcopy(new) == new
