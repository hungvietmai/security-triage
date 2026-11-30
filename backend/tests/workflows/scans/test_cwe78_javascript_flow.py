"""The JavaScript/TypeScript flow of CWE-78: command-injection-js-v0.1 and multi-cwe-v0.28.

`command-injection-js-v0.1` is the JavaScript configuration of command-injection-v0.11 with the
profile's own CodeQL pack (byte copies of the two standard queries plus a query whose source is the
input of an MCP tool call) and the evidence-backed review list. `multi-cwe-v0.28` gives the family
`command-injection` one member per language under family-composition-v0.3: command-injection-v0.9
for Python, by its unchanged manifest, and the new member for JavaScript/TypeScript.

The scans reuse the synthetic source and the scripted tools of test_cwe78_javascript_member: a
promisified `exec` only a project Semgrep rule reports, and a plain `exec` ESLint reports, each in
`lib/run.js` and in `test/run.js`. Here the scripted CodeQL step also reports the MCP query's alert
on the promisified call when the config runs that query. The locator's reader, the merge, rule
claims, the priority policy, adjudication, the scope step, the list step and persistence are the
real code. Neither profile is registered in the application: the scans name them through a copy of
the settings.
"""

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from app.core.config import Settings, get_settings
from app.scanners.pipeline import PipelineResult
from app.scanners.profile import (
    PRIMARY_PER_LANGUAGE,
    CompositeProfile,
    ProfileError,
    ScanProfile,
    check_language_primaries,
    language_view,
    load_any_profile,
)
from app.workflows.scans import task as scan_module
from app.workflows.scans.families import members_of
from tests.workflows.scans import test_cwe78_javascript_member as base
from tests.workflows.scans import test_cwe78_review_scope as python_scope
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401

MEMBER, COMPOSITE = "command-injection-js-v0.1", "multi-cwe-v0.28"
MANIFESTS = {
    MEMBER: "profiles/command-injection-js-v0.1/profile.json",
    COMPOSITE: "profiles/multi-cwe-v0.28/profile.json",
}
PACK = "rules/codeql/command-injection-mcp-js-v0.1"
MCP_QUERY, MCP_RULE = "queries/McpCommandInjection.ql", "st/cwe-78-js/mcp-command-injection"
LIST = "evidence-list-v1"
# The scripted tools of the base test, kept by name: the scans below replace `base._pipeline`.
_SCRIPTED_TOOLS = base._pipeline


@pytest.fixture
def flow_profiles(monkeypatch: pytest.MonkeyPatch) -> Settings:
    """Settings that also name the two unregistered profiles, for the scan task only."""
    settings = get_settings()
    extended = settings.model_copy(
        update={"scan_profiles": {**settings.scan_profiles, **MANIFESTS}}
    )
    monkeypatch.setattr(scan_module, "get_settings", lambda: extended)
    return extended


def _load(profile: str) -> Any:
    settings = get_settings()
    manifest = MANIFESTS.get(profile) or settings.scan_profiles[profile]
    return load_any_profile(settings.triage_root, manifest)


def _with_mcp_alert(**kwargs: Any) -> PipelineResult:
    """The scripted tools of the base test; CodeQL adds the MCP query's alert when it runs it."""
    result = _SCRIPTED_TOOLS(**kwargs)
    if MCP_QUERY not in kwargs["codeql_queries"]:
        return result
    snapshot = kwargs["snapshot_sha256"]
    for number, path in enumerate((base.CODE, base.TEST)):
        alert = base._finding(f"codeql:0:{number}", MCP_RULE, path, base.COMMAND, snapshot)
        # A path from the handler's parameter to the command argument of the located call.
        alert["raw_result"] = {
            "codeFlows": [
                {
                    "threadFlows": [
                        {
                            "locations": [
                                {
                                    "location": {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": path},
                                            "region": base._span(text),
                                        }
                                    }
                                }
                                for text in ("name", base.COMMAND)
                            ]
                        }
                    ]
                }
            ]
        }
        result.findings.append(alert)
    return result


def _scan_with_mcp(engine: Engine, profile: str, monkeypatch: pytest.MonkeyPatch) -> Any:
    with monkeypatch.context() as patch:
        patch.setattr(base, "_pipeline", _with_mcp_alert)
        return base._scan(engine, profile)


def test_the_member_is_the_javascript_config_of_v0_11_plus_the_pack_and_the_list() -> None:
    new, old = _load(MEMBER), _load("command-injection-v0.11")
    assert isinstance(new, ScanProfile) and isinstance(old, ScanProfile)
    assert list(new.configs) == ["javascript"]
    assert new.policy == old.policy and new.policy_sha256 == old.policy_sha256
    assert new.sink_locators["javascript"] == old.sink_locators["javascript"]

    config, before = new.configs["javascript"], old.configs["javascript"]
    changed = {key for key in config.keys() | before.keys() if config.get(key) != before.get(key)}
    assert changed == {
        "config_id",
        "purpose",
        "codeql_query_pack",
        "codeql_query_pack_id",
        "codeql_pack_files",
        "codeql_queries",
        "codeql_query_sha256",
        "codeql_query_rules",
        "review_list",
    }
    assert config["review_list"] == LIST and config["codeql_query_pack"] == PACK
    # The two standard queries are byte copies: the hashes v0.11 pins for the installed pack.
    copies = {
        "queries/CommandInjection.ql": "Security/CWE-078/CommandInjection.ql",
        "queries/UnsafeShellCommandConstruction.ql": (
            "Security/CWE-078/UnsafeShellCommandConstruction.ql"
        ),
    }
    for copy, standard in copies.items():
        assert config["codeql_query_sha256"][copy] == before["codeql_query_sha256"][standard]
        data = (new.root / PACK / copy).read_bytes()
        assert hashlib.sha256(data).hexdigest() == config["codeql_query_sha256"][copy]
    assert config["codeql_queries"] == [*copies, MCP_QUERY]
    assert config["codeql_query_rules"][MCP_QUERY] == MCP_RULE

    # Rule claims: v4's JavaScript entries; only the CodeQL ones name the profile's pack.
    claims, earlier = new.rule_claims, old.rule_claims
    assert claims["version"] == "rule-claims-js-v1"
    kept = [rule for rule in claims["rules"] if rule["tool"] != "codeql"]
    assert kept == [
        rule
        for rule in earlier["rules"]
        if rule.get("language") == "javascript" and rule["tool"] != "codeql"
    ]
    codeql = {rule["rule_id"]: rule for rule in claims["rules"] if rule["tool"] == "codeql"}
    assert set(codeql) == set(config["codeql_query_rules"].values())
    for rule in earlier["rules"]:
        if rule["tool"] == "codeql" and rule.get("language") == "javascript":
            mine = codeql[rule["rule_id"]]
            same = ("definition_sha256", "claim_family", "claim_kind", "source_type")
            assert all(mine[key] == rule[key] for key in same)
            assert mine["query_pack"] == config["codeql_query_pack_id"]
    mcp = codeql[MCP_RULE]
    assert mcp["claim_family"] == "flow" and mcp["audit_oriented"] is False
    assert mcp["source_type"] == "mcp_tool_input"
    assert mcp["definition_sha256"] == config["codeql_query_sha256"][MCP_QUERY]


def test_multi_cwe_v0_28_gives_cwe_78_one_member_per_language() -> None:
    new, old = _load(COMPOSITE), _load("multi-cwe-v0.26")
    assert isinstance(new, CompositeProfile) and isinstance(old, CompositeProfile)
    assert new.composition == PRIMARY_PER_LANGUAGE
    python, javascript = new.members[0][1], new.members[1][1]
    assert [family for family, _ in new.members[:2]] == ["command-injection"] * 2
    # Python: the measured member, by its unchanged manifest, serving Python only.
    measured = _load("command-injection-v0.9")
    assert python.manifest_sha256 == measured.manifest_sha256
    assert list(python.configs) == ["python"]
    assert python.configs["python"] == measured.configs["python"]
    assert javascript.profile_id == MEMBER and list(javascript.configs) == ["javascript"]
    # Every other member is that of the standard scan mode.
    for (family, member), (other, before) in zip(new.members[2:], old.members[1:], strict=True):
        assert family == other and member.manifest_sha256 == before.manifest_sha256
    # The scan covers the languages of both priority members, each run by its own member.
    assert list(new.configs) == ["javascript", "python"]
    assert new.configs["javascript"] is javascript.configs["javascript"]
    assert new.configs["python"] is python.configs["python"]
    ordered = members_of(new)
    assert [member.profile.profile_id for member in ordered[:2]] == [
        "command-injection-v0.9",
        MEMBER,
    ]
    assert scan_module.worst_case_seconds(new) == scan_module.worst_case_seconds(old)


def test_a_member_cannot_serve_a_language_it_does_not_configure_or_share_one() -> None:
    python, javascript = _load("command-injection-v0.9"), _load(MEMBER)
    assert list(language_view(python, ["python"]).configs) == ["python"]
    for languages in (["ruby"], [], ["python", "python"], "python"):
        with pytest.raises(ProfileError, match="languages it does not configure"):
            language_view(python, languages)
    # Unrestricted, v0.9 also configures JavaScript: two members would run its scanners.
    with pytest.raises(ProfileError, match="Two members run the scanners for javascript"):
        check_language_primaries([("command-injection", python), ("command-injection", javascript)])
    check_language_primaries(
        [
            ("command-injection", language_view(python, ["python"])),
            ("command-injection", javascript),
        ]
    )


def test_only_the_new_composition_restricts_a_member(tmp_path: Path) -> None:
    root = get_settings().triage_root
    raw = json.loads((root / MANIFESTS[COMPOSITE]).read_bytes())
    raw["composition"] = "family-composition-v0.2"
    # A manifest outside the repository still pins the repository's files by relative path.
    for relative in raw["files"]:
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((root / relative).read_bytes())
    for relative in json.loads((root / raw["members"][0]["profile"]).read_bytes())["files"]:
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((root / relative).read_bytes())
    manifest = tmp_path / "composite.json"
    manifest.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ProfileError, match="Only family-composition-v0.3"):
        load_any_profile(tmp_path, "composite.json")


@pytest.mark.usefixtures("flow_profiles")
def test_without_an_mcp_alert_the_member_decides_as_v0_11_and_marks_each_unit(
    engine: Engine,
) -> None:
    new, old = base._scan(engine, MEMBER), base._scan(engine, "command-injection-v0.11")
    assert set(new) == set(old)
    for place, before in old.items():
        after = new[place]
        assert after["unit"] == before["unit"]
        assert base._decision(after) == base._decision(before)
        assert after["adjudication"] == before["adjudication"]
        different = {
            key for key in after.keys() | before.keys() if after.get(key) != before.get(key)
        }
        assert different <= {*base.PROVENANCE, "finding_evidence", "review_list"}
        if after["disposition"] == "review":
            # A pattern rule alone and ESLint alone: under review, on the reference list.
            assert after["priority"] not in {"P1", "P2"}
            assert after["review_list"]["list"] == "reference"
            assert after["review_list"]["version"] == LIST
        else:
            assert after["disposition"] == base.OUTSIDE and "review_list" not in after
        assert after["rule_claims_version"] == "rule-claims-js-v1"
        assert "review_list" not in before


@pytest.mark.usefixtures("flow_profiles")
def test_an_mcp_flow_alert_lifts_the_call_to_the_review_list(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _scan_with_mcp(engine, MEMBER, monkeypatch)
    lifted = result[(base.CODE, base.PROMISIFIED_LINE)]
    claims = {claim["canonical_rule_id"]: claim for claim in lifted["finding_evidence"]}
    assert set(claims) == {"st-js-promisified-exec", MCP_RULE}
    mcp = claims[MCP_RULE]
    assert mcp["definition_verified"] is True and mcp["claim_family"] == "flow"
    assert mcp["source_type"] == "mcp_tool_input" and mcp["trace_status"] == "valid_endpoint"
    # CodeQL's flow reaches the shell command a second tool reported: the first tier.
    assert lifted["tools"] == ["codeql", "semgrep"]
    assert lifted["priority"] == "P1" and lifted["disposition"] == "review"
    assert lifted["review_list"]["list"] == "review"
    assert {"strong_flow", "agreement", "shell_semantics"} <= set(lifted["review_list"]["evidence"])
    # The call only ESLint reports has no flow claim: still under review, on the reference list.
    plain = result[(base.CODE, base.PLAIN_LINE)]
    assert plain["disposition"] == "review" and plain["review_list"]["list"] == "reference"
    # Test code leaves the review by scope, with or without a flow claim, and gets no entry.
    for line in (base.PROMISIFIED_LINE, base.PLAIN_LINE):
        outside = result[(base.TEST, line)]
        assert outside["disposition"] == base.OUTSIDE and "review_list" not in outside
    assert result[(base.TEST, base.PROMISIFIED_LINE)]["priority"] == "P1"


@pytest.mark.usefixtures("standard_pack", "flow_profiles")
def test_the_composite_decides_javascript_as_the_member_alone(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    alone = _scan_with_mcp(engine, MEMBER, monkeypatch)
    together = _scan_with_mcp(engine, COMPOSITE, monkeypatch)
    assert set(alone) == set(together)
    for place, assessment in alone.items():
        assert base._decision(together[place]) == base._decision(assessment)
        assert together[place]["unit"]["sink_kind"] == assessment["unit"]["sink_kind"]
        assert together[place].get("review_list") == assessment.get("review_list")


@pytest.mark.usefixtures("standard_pack", "flow_profiles")
def test_the_composite_decides_python_as_the_measured_scan_mode(
    client: TestClient, engine: Engine
) -> None:
    # The Python fixture of the review-scope test: units in code and in test code, some filtered.
    scans = {
        profile: python_scope._scan(engine, profile) for profile in (COMPOSITE, "multi-cwe-v0.21")
    }
    after = python_scope._by_place(python_scope._units(client, scans[COMPOSITE]))
    before = python_scope._by_place(python_scope._units(client, scans["multi-cwe-v0.21"]))
    assert set(after) == set(before) and after
    assert {unit["disposition"] for unit in after.values()} >= {"review", base.OUTSIDE}
    for place, unit in before.items():
        for key in ("unit_key", "priority", "disposition", "filter_rule", "sink_kind"):
            assert after[place][key] == unit[key], (place, key)
