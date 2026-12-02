"""The candidate registry: what a candidate must provide, collisions, numbering, loading.

Synthetic candidates only: an existing pinned profile of this repository stands in for a member
built elsewhere, so no candidate's files are needed here.
"""

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from app.scanners import candidates as ca
from app.scanners.profile import load_member_profile

ROOT = Path(__file__).resolve().parents[3]
MANIFEST = "profiles/command-injection-py-v0.3/profile.json"
MEMBER = load_member_profile(ROOT, MANIFEST)


def entry(candidate_id: str = "dummy", **changes: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "candidate_id": candidate_id,
        "origin": {"worktree": "elsewhere", "branch": "b", "base_commit": "be4497a"},
        "judgement": {"document": "JUDGE/VERDICTS.md", "sha256": "0" * 64, "verdict": "KEEP"},
        "selected": False,
        "members": [
            {
                "profile_id": MEMBER.profile_id,
                "manifest": MANIFEST,
                "manifest_sha256": MEMBER.manifest_sha256,
                "family": "command-injection",
                "languages": ["python"],
            }
        ],
        "composites": [{"profile_id": "multi-cwe-v0.37", "manifest_sha256": "a" * 64}],
        "rule_packs": [],
        "code": {"new_files": [], "shared_edits": []},
        "tests": ["backend/tests/x.py"],
        "keys_off_proof": {"document": "RESULT.md", "sha256": "1" * 64},
        "integrated_as": None,
    }
    return {**base, **changes}


def registry(*entries: dict[str, Any]) -> ca.Registry:
    return ca.parse_registry(
        {"kind": "candidate-registry", "schema": 1, "candidates": list(entries)}
    )


def test_a_judged_candidate_loads_where_it_lives_and_only_as_registered(tmp_path):
    path = tmp_path / "CANDIDATES.json"
    path.write_text(
        json.dumps({"kind": "candidate-registry", "schema": 1, "candidates": [entry()]}),
        encoding="utf-8",
    )
    loaded = ca.load_registry(path)
    member = ca.load_member(loaded, "dummy", MEMBER.profile_id, root=ROOT)
    assert member.manifest_sha256 == MEMBER.manifest_sha256
    assert loaded.families() == {MEMBER.profile_id: "command-injection"}
    assert loaded.get("dummy").claims() == [
        (MEMBER.profile_id, MEMBER.manifest_sha256),
        ("multi-cwe-v0.37", "a" * 64),
    ]
    # Judged but not selected: a replay is allowed, integration is not.
    with pytest.raises(ca.CandidateError, match="not selected for integration"):
        ca.load_member(loaded, "dummy", MEMBER.profile_id, root=ROOT, purpose=ca.INTEGRATE)
    selected = registry(
        entry(selected=True, integrated_as={"profile_id": "x", "manifest_sha256": "y"})
    )
    assert (
        ca.load_member(
            selected, "dummy", MEMBER.profile_id, root=ROOT, purpose=ca.INTEGRATE
        ).profile_id
        == MEMBER.profile_id
    )
    assert selected.get("dummy").integrated_as == {"profile_id": "x", "manifest_sha256": "y"}


def test_a_candidate_that_changed_or_was_not_kept_is_refused():
    changed = entry()
    changed["members"][0]["manifest_sha256"] = "0" * 64
    with pytest.raises(ca.CandidateError, match="differs from the registered manifest"):
        ca.load_member(registry(changed), "dummy", MEMBER.profile_id, root=ROOT)
    dropped = entry(judgement={"document": "d", "verdict": "DROP"})
    with pytest.raises(ca.CandidateError, match="was not judged KEEP"):
        ca.load_member(registry(dropped), "dummy", MEMBER.profile_id, root=ROOT)
    assert registry(dropped).families() == {}
    with pytest.raises(ca.CandidateError, match="provides no member"):
        ca.load_member(registry(entry()), "dummy", "other-v0.1", root=ROOT)
    with pytest.raises(ca.CandidateError, match="Unknown candidate"):
        registry(entry()).get("missing")
    with pytest.raises(ca.CandidateError, match="Unknown purpose"):
        ca.require(registry(entry()).get("dummy"), "publish")


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda e: e.pop("keys_off_proof"), "does not provide: keys_off_proof"),
        (lambda e: e.pop("tests"), "does not provide: tests"),
        (lambda e: e.update(judgement={"verdict": "KEEP"}), "names no verdict document"),
        (lambda e: e.update(keys_off_proof={}), "names no keys-off proof"),
        (lambda e: e.update(members=[]), "provides no member profile"),
        (lambda e: e.update(selected="yes"), "selected is true or false"),
        (lambda e: e["members"][0].pop("family"), "Malformed candidate registry"),
    ],
)
def test_a_candidate_must_provide_everything_the_interface_names(change, message):
    broken = entry()
    change(broken)
    with pytest.raises(ca.CandidateError, match=message):
        registry(broken)


def test_malformed_registries_are_refused(tmp_path):
    with pytest.raises(ca.CandidateError, match="Not a candidate registry"):
        ca.parse_registry({"kind": "other", "schema": 1, "candidates": []})
    with pytest.raises(ca.CandidateError, match="share a candidate_id"):
        registry(entry(), entry())
    with pytest.raises(ca.CandidateError, match="unreadable"):
        ca.load_registry(tmp_path / "missing.json")
    (tmp_path / "list.json").write_text("[]", encoding="utf-8")
    with pytest.raises(ca.CandidateError, match="JSON object"):
        ca.load_registry(tmp_path / "list.json")


def second(candidate_id: str, profile_id: str, sha256: str, composites: Any = ()) -> dict[str, Any]:
    other = copy.deepcopy(entry(candidate_id, composites=list(composites)))
    other["members"][0].update(profile_id=profile_id, manifest_sha256=sha256)
    return other


def test_one_number_claimed_for_two_manifests_is_a_collision_with_a_numbering_proposal():
    """The situation of 2026-12-01: two agents issued py-v0.4, and two issued multi-cwe-v0.36/37."""
    existing = {"command-injection-py-v0.3": "3" * 64, "multi-cwe-v0.35": "5" * 64}
    round_one = second(
        "round-1",
        "command-injection-py-v0.4",
        "a" * 64,
        [{"profile_id": "multi-cwe-v0.36", "manifest_sha256": "b" * 64}],
    )
    c1 = second(
        "c1",
        "command-injection-py-v0.5",
        "c" * 64,
        [{"profile_id": "multi-cwe-v0.37", "manifest_sha256": "d" * 64}],
    )
    evidence = second("evidence", "command-injection-py-v0.4", "e" * 64)
    consol = second(
        "consol",
        "sql-injection-v0.11",
        "f" * 64,
        [
            {"profile_id": "multi-cwe-v0.36", "manifest_sha256": "1" * 64},
            {"profile_id": "multi-cwe-v0.37", "manifest_sha256": "2" * 64},
        ],
    )
    reg = registry(round_one, c1, evidence, consol)
    found = ca.collisions(reg, existing)
    assert [c["profile_id"] for c in found] == [
        "command-injection-py-v0.4",
        "multi-cwe-v0.36",
        "multi-cwe-v0.37",
    ]
    assert found[0]["claims"] == [
        {"manifest_sha256": "a" * 64, "claimed_by": ["round-1"]},
        {"manifest_sha256": "e" * 64, "claimed_by": ["evidence"]},
    ]
    proposals = ca.numbering_proposal(reg, existing)
    assert [(p["candidate_id"], p["claimed_id"], p["proposed_id"]) for p in proposals] == [
        ("evidence", "command-injection-py-v0.4", "command-injection-py-v0.6"),
        ("consol", "multi-cwe-v0.36", "multi-cwe-v0.38"),
        ("consol", "multi-cwe-v0.37", "multi-cwe-v0.39"),
    ]
    assert all(
        "re-issue" in p["keys_off_proof"] or "again" in p["keys_off_proof"] for p in proposals
    )


def test_the_same_manifest_under_the_same_number_is_no_collision():
    reg = registry(entry("a"), entry("b"))
    existing = {MEMBER.profile_id: MEMBER.manifest_sha256}
    assert ca.collisions(reg, existing) == []
    assert ca.numbering_proposal(reg, existing) == []
    clash = ca.collisions(reg, {MEMBER.profile_id: "0" * 64})
    assert clash[0]["claims"][0]["claimed_by"] == ["checkout"]
    proposals = ca.numbering_proposal(reg, {MEMBER.profile_id: "0" * 64})
    # The same manifest claimed by two candidates is re-issued once, after the highest number.
    assert [p["proposed_id"] for p in proposals] == ["command-injection-py-v0.4"] * 2
    unnumbered = second("x", "wrapper", "9" * 64)
    with pytest.raises(ca.CandidateError, match="has no version number"):
        ca.numbering_proposal(registry(unnumbered), {"wrapper": "0" * 64})
