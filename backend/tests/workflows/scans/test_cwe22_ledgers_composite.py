"""multi-cwe-v0.18: the CWE-22 members of multi-cwe-v0.12 with reason ledgers, in a composite scan.

Tools are scripted at their boundary as in test_path_evidence_rule (the JavaScript evidence pass)
and test_families (the Python safety-evidence pass, whose results name no sources). Everything
between the tools' output and the API is the real code. The alerts are synthetic: the cases where
the new members decide otherwise than the old ones do not occur in stored data, so these are
behaviour tests.

What must hold:
- v0.18 is v0.12 with the two CWE-22 members replaced, and each new member detects and assesses as
  the old one (same configuration, pack, queries and rule);
- JavaScript: every alert of a unit gets a ledger entry with G6's conditions, scope, flows and SARIF
  links; decisions are G6's, except that a call still holding an unrefuted alert is kept;
- Python: a location whose alerts name no source is kept (D6), with the reason, where v0.12 filters;
- through the API and the SARIF export, each alert carries its own reason.
"""

import dataclasses
from typing import Any

from app.scanners.profile import CompositeProfile, DetectionProfile, EvidenceProfile
from app.triage.path_evidence import PATH_NOT_EXAMINED, RULE_WITHOUT_EVIDENCE
from app.triage.path_evidence_ledger import (
    ALERT_IN_CALL_NOT_REFUTED,
    G6_RULE,
    KEPT_IN_CALL_DECISION,
    LEDGER_VERSION,
)
from app.triage.safety_ledger_v2 import BASELINE_SOURCES_MISSING, SOURCES_UNKNOWN_DECISION
from app.workflows.scans import task as scan_task
from tests.workflows.scans.test_path_evidence_rule import (
    CONTROL,
    PLACES,
    EvidenceTools,
    _decisions,
    _shifted,
)
from tests.workflows.scans.test_path_traversal_js_family import _family, _in_units_once
from tests.workflows.scans.test_path_traversal_languages import (
    FAMILY,
    INPUTS,
    LanguageTools,
    _compose,
    _scan,
)
from tests.workflows.scans.test_sql_family import standard_pack  # noqa: F401
from tests.workflows.scans.test_xss_family import _load

PROFILE = "multi-cwe-v0.18"
BASELINE = "multi-cwe-v0.12"
G6_ONLY = "multi-cwe-v0.9"
SWAPPED = {
    "path-traversal-v0.2": "path-traversal-v0.5",
    "path-traversal-js-v0.3": "path-traversal-js-v0.4",
}


@dataclasses.dataclass
class CallTools(EvidenceTools):
    """EvidenceTools whose control results can name a call whose region holds another place."""

    call_region: dict[str, str] = dataclasses.field(default_factory=dict)

    def analyze(self, **kwargs: Any) -> tuple[Any, list[Any], bool]:
        record, results, ok = super().analyze(**kwargs)
        for result in results:
            if result.get("rule_id") != CONTROL:
                continue
            place = next(
                (name for name, region in PLACES.items() if region == result["reported_region"]),
                None,
            )
            holder = self.call_region.get(place or "")
            if holder is not None:
                result["raw_result"]["relatedLocations"][0]["physicalLocation"]["region"] = dict(
                    PLACES[holder]
                )
        return record, results, ok


def _entries(result: Any) -> dict[str, list[dict[str, Any]]]:
    """Each JavaScript CWE-22 place's ledger entries."""
    part = _family(result, FAMILY)
    corners = {name: (r["startLine"], r["startColumn"]) for name, r in PLACES.items()}
    decided = {a["unit_id"]: a for a in part.assessments}
    out = {}
    for unit in part.units:
        region = unit["reported_region"]
        place = next(
            n for n, c in corners.items() if c == (region["startLine"], region["startColumn"])
        )
        out[place] = decided[unit["unit_id"]]["adjudication"]["reasons"]
    return out


def test_v0_18_is_v0_12_with_the_cwe_22_members_replaced():
    ours, baseline = _load(PROFILE), _load(BASELINE)
    assert isinstance(ours, CompositeProfile) and isinstance(baseline, CompositeProfile)
    assert ours.composition == baseline.composition
    for (family, member), (old_family, old_member) in zip(
        ours.members, baseline.members, strict=True
    ):
        assert family == old_family
        if old_member.profile_id in SWAPPED:
            assert member.profile_id == SWAPPED[old_member.profile_id]
            assert member.configs == old_member.configs
            if isinstance(member, DetectionProfile):
                assert isinstance(old_member, DetectionProfile)
                assert (member.rules, member.priority, member.evidence) == (
                    old_member.rules,
                    old_member.priority,
                    old_member.evidence,
                )
            else:
                assert isinstance(member, EvidenceProfile) and isinstance(
                    old_member, EvidenceProfile
                )
                assert (member.query_pack, member.baseline_rule, member.evidence_rule) == (
                    old_member.query_pack,
                    old_member.baseline_rule,
                    old_member.evidence_rule,
                )
            continue
        assert (member.profile_id, member.manifest_sha256) == (
            old_member.profile_id,
            old_member.manifest_sha256,
        )
    assert scan_task.worst_case_seconds(ours) == scan_task.worst_case_seconds(baseline)


def test_g6_decisions_stay_and_every_alert_records_its_evidence(tmp_path):
    tools = EvidenceTools(proven=frozenset(PLACES))
    ours = _compose(tmp_path / "ours", tools, "javascript", PROFILE)
    g6 = _compose(tmp_path / "g6", EvidenceTools(proven=frozenset(PLACES)), "javascript", G6_ONLY)
    assert _decisions(ours) == _decisions(g6)
    entries = _entries(ours)
    (proven,) = entries["argument"]
    assert (proven["status"], proven["refuted_by"]) == ("refuted", G6_RULE)
    g6_record = proven["g6"]
    assert all(v is True for k, v in g6_record["conditions"].items()), g6_record["conditions"]
    assert g6_record["control_raw_id"].startswith("codeql-evidence-path-traversal:0:")
    assert g6_record["evidence_raw_id"].startswith("codeql-evidence-path-traversal:1:")
    assert "multer configurations" in g6_record["evidence_message"]
    assert g6_record["scope"]["call"]["startLine"] >= 900
    assert {a["status"] for a in g6_record["assumptions"]} == {"checked_by_query", "declared"}
    # The zipslip place: one entry per alert, the zipslip one never checked by the pack.
    by_rule = {e["rule_id"]: e for e in entries["own"]}
    assert by_rule["js/zipslip"]["status"] == "not_checked"
    assert by_rule["js/zipslip"]["kept_because"] == RULE_WITHOUT_EVIDENCE
    for entry in entries["own"]:
        assert entry["g6"]["conditions"]["rule_covered_by_evidence"] is (
            entry["rule_id"] == "js/path-injection"
        )
    part = _family(ours, FAMILY)
    assert {a["adjudication"]["version"] for a in part.assessments} == {LEDGER_VERSION}


def test_an_alert_the_control_query_misses_inside_the_call_keeps_its_sibling(tmp_path):
    # The control query reports "own" one column off (so G6 never sees it in the call), and the
    # call that holds "argument" spans exactly the place of "own": G6 alone filters "argument".
    def tools() -> CallTools:
        return CallTools(
            proven=frozenset(PLACES),
            shift_control=frozenset({"own"}),
            call_region={"argument": "own"},
        )

    g6 = _decisions(_compose(tmp_path / "g6", tools(), "javascript", G6_ONLY))
    assert g6["argument"][0] == "filtered" and g6["own"][3] == (RULE_WITHOUT_EVIDENCE,)
    ours = _compose(tmp_path / "ours", tools(), "javascript", PROFILE)
    decided = _decisions(ours)
    assert decided["argument"] == (
        "review",
        KEPT_IN_CALL_DECISION,
        None,
        (ALERT_IN_CALL_NOT_REFUTED,),
    )
    assert decided["sql"] == g6["sql"] and decided["own"] == g6["own"]
    (entry,) = _entries(ours)["argument"]
    assert (entry["status"], entry["kept_because"]) == ("open", ALERT_IN_CALL_NOT_REFUTED)
    others = entry["g6"]["scope"]["others_in_call"]
    assert [(o["refuted"], o["examined_by_control_query"]) for o in others] == [(False, False)]
    assert entry["g6"]["conditions"]["every_alert_in_call_refuted"] is False


def test_a_place_the_control_query_misses_is_not_checked(tmp_path):
    tools = EvidenceTools(proven=frozenset(PLACES), shift_control=frozenset({"sql"}))
    entries = _entries(_compose(tmp_path, tools, "javascript", PROFILE))
    (entry,) = entries["sql"]
    assert (entry["status"], entry["kept_because"]) == ("not_checked", PATH_NOT_EXAMINED)
    assert entry["g6"]["conditions"]["control_examined_exact_region"] is False
    assert _shifted(PLACES["sql"]) != PLACES["sql"]


def test_the_python_member_keeps_locations_whose_alerts_name_no_source(tmp_path):
    # The scripted CWE-22 pack names no source; location "b" is hidden by the evidence query.
    old = _compose(tmp_path / "old", LanguageTools(), "python", BASELINE)
    new = _compose(tmp_path / "new", LanguageTools(), "python", PROFILE)
    old_part, new_part = _family(old, FAMILY), _family(new, FAMILY)
    assert old_part.units == new_part.units
    before = {a["unit_id"]: a for a in old_part.assessments}
    changed = [
        a for a in new_part.assessments if a["disposition"] != before[a["unit_id"]]["disposition"]
    ]
    assert changed and all(before[a["unit_id"]]["disposition"] == "filtered" for a in changed)
    for assessment in changed:
        assert (assessment["disposition"], assessment["decision_id"]) == (
            "review",
            SOURCES_UNKNOWN_DECISION,
        )
        assert {e["kept_because"] for e in assessment["adjudication"]["reasons"]} == {
            BASELINE_SOURCES_MISSING
        }


def test_v0_18_through_the_api_and_the_sarif_export(client, engine):
    tools = CallTools(
        proven=frozenset(PLACES), shift_control=frozenset({"own"}), call_region={"argument": "own"}
    )
    scan_id, status = _scan(engine, tools, INPUTS["mixed"], PROFILE)
    assert status == "completed"
    sarif = client.get(f"/api/v1/scans/{scan_id}/report.sarif").json()
    reasons = [
        (
            run["properties"]["language"],
            r["ruleId"],
            r["properties"]["securityTriage"].get("reason"),
        )
        for run in sarif["runs"]
        for r in run["results"]
        if r["properties"]["securityTriage"].get("analysisFamily") == FAMILY
    ]
    js = [reason for language, rule, reason in reasons if language == "javascript"]
    assert js and all(reason is not None for reason in js)
    assert {r["status"] for r in js} >= {"open", "refuted", "not_checked"}
    py = [
        reason
        for language, rule, reason in reasons
        if language == "python" and rule == "st/cwe-22/none"
    ]
    assert py and {r["keptBecause"] for r in py} == {BASELINE_SOURCES_MISSING}
    units = client.get(
        f"/api/v1/scans/{scan_id}/units", params={"limit": 100, "family": FAMILY}
    ).json()
    detail = client.get(f"/api/v1/scans/{scan_id}/units/{units['items'][0]['id']}").json()
    for finding in detail["findings"]:
        result = sarif["runs"][finding["sarif_run_index"]]["results"][finding["sarif_result_index"]]
        assert result["ruleId"] == finding["rule_id"]


def test_a_partial_python_cwe_22_pass_keeps_every_alert_in_exactly_one_unit(tmp_path):
    # v0.12 holds a partial run's alerts as units of the composition; v0.18's ledger makes its own
    # units at U instead. The two must never both hold an alert.
    def partial() -> LanguageTools:
        tools = LanguageTools()
        tools.python.path_pass = "partial"  # the Python CWE-22 pack's pass
        return tools

    new = _compose(tmp_path / "new", partial(), "python", PROFILE)
    old = _compose(tmp_path / "old", partial(), "python", BASELINE)
    assert _in_units_once(new) and _in_units_once(old)
    part = _family(new, FAMILY)
    assert part.status == "partial" and part.units
    assert {a["priority"] for a in part.assessments} == {"U"}
    assert {a["disposition"] for a in part.assessments} == {"review"}
    assert {tuple(a["adjudication"]["kept_because"]) for a in part.assessments} == {
        ("run_incomplete",)
    }
    assert not any(held.family == FAMILY for held in new.held)
