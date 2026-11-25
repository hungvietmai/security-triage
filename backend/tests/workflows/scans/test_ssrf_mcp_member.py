"""multi-cwe-v0.11: multi-cwe-v0.9 with ssrf-v0.2, a CWE-918 member with an MCP tool-input query.

What must hold: every other member is that of multi-cwe-v0.9, byte for byte; ssrf-v0.2 runs its
queries from the project's pinned packs, and the standard queries in those packs are the files
ssrf-v0.1 pins (same names, same SHA-256), so the only new detection is the MCP query; the scan's
worst case and the task limits are those of multi-cwe-v0.9. The queries themselves are checked by
the packs' synthetic suites (rules/codeql/ssrf-mcp-*-v0.1/tests/check.py) and by the MCP SSRF
study (artifacts/cwe918-mcp-eval/).
"""

from pathlib import Path

from app.core.config import get_settings
from app.scanners.profile import CompositeProfile, DetectionProfile, load_any_profile
from app.workers.celery_app import celery_app
from app.workflows.scans import task as scan_task
from app.workflows.scans.families import FAMILY_OF_PROFILE

PROFILE = "multi-cwe-v0.11"
BASELINE = "multi-cwe-v0.9"
MEMBER = "ssrf-v0.2"
OLD_MEMBER = "ssrf-v0.1"
PACKS = {"javascript": "rules/codeql/ssrf-mcp-js-v0.1", "python": "rules/codeql/ssrf-mcp-py-v0.1"}
CWE918 = "Security/CWE-918"
PY_FULL, PY_PARTIAL = "FullServerSideRequestForgery.ql", "PartialServerSideRequestForgery.ql"
STANDARD = {
    "javascript": {"queries/RequestForgery.ql": f"{CWE918}/RequestForgery.ql"},
    "python": {f"queries/{q}": f"{CWE918}/{q}" for q in (PY_FULL, PY_PARTIAL)},
}
MCP_QUERY = "queries/McpRequestForgery.ql"
MCP_RULES = {
    "javascript": "st/cwe-918-js/mcp-request-forgery",
    "python": "st/cwe-918-py/mcp-request-forgery",
}


def _load(profile_id: str) -> CompositeProfile:
    settings = get_settings()
    profile = load_any_profile(settings.triage_root, settings.scan_profiles[profile_id])
    assert isinstance(profile, CompositeProfile)
    return profile


def _member(profile: CompositeProfile, family: str) -> DetectionProfile:
    found = [member for name, member in profile.members if name == family]
    assert len(found) == 1 and isinstance(found[0], DetectionProfile)
    return found[0]


def test_v0_11_is_v0_9_with_only_the_ssrf_member_replaced():
    ours, baseline = _load(PROFILE), _load(BASELINE)
    assert ours.composition == baseline.composition
    assert [family for family, _ in ours.members] == [family for family, _ in baseline.members]
    for (family, mine), (_, theirs) in zip(ours.members, baseline.members, strict=True):
        if family == "ssrf":
            assert (mine.profile_id, theirs.profile_id) == (MEMBER, OLD_MEMBER)
        else:
            assert mine.profile_id == theirs.profile_id
            assert mine.manifest_sha256 == theirs.manifest_sha256
    assert FAMILY_OF_PROFILE[MEMBER] == FAMILY_OF_PROFILE[OLD_MEMBER] == "ssrf"
    worst = scan_task.worst_case_seconds(ours)
    assert worst == scan_task.worst_case_seconds(baseline)
    assert worst < scan_task.SOFT_TIME_LIMIT < scan_task.TIME_LIMIT
    assert scan_task.TIME_LIMIT < celery_app.conf.broker_transport_options["visibility_timeout"]


def test_ssrf_v0_2_adds_only_the_mcp_query_to_the_standard_queries_of_ssrf_v0_1():
    root = Path(get_settings().triage_root)
    ours = _member(_load(PROFILE), "ssrf")
    old = _member(_load(BASELINE), "ssrf")
    assert ours.evidence is None and ours.crosscheck is None
    for language, pack in PACKS.items():
        config, old_config = ours.configs[language], old.configs[language]
        assert config["codeql_query_pack"] == pack
        assert config["jobs"] == old_config["jobs"]
        assert config["timeout_seconds"] == old_config["timeout_seconds"]
        copies = STANDARD[language]
        for copy, original in copies.items():
            pinned = old_config["codeql_query_sha256"][original]
            assert config["codeql_query_sha256"][copy] == pinned
        assert set(config["codeql_queries"]) - set(copies) == {MCP_QUERY}
        query = (root / pack / MCP_QUERY).read_text(encoding="utf-8")
        assert MCP_RULES[language] in query
        assert set(ours.rules[language]) == set(old.rules[language]) | {MCP_RULES[language]}
        assert all(cwes == ["CWE-918"] for cwes in ours.rules[language].values())
