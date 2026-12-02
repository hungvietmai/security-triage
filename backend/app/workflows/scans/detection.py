"""Detect and keep: rank nothing, filter nothing, hold every alert for a reviewer.

A detection profile runs pinned queries of the standard CodeQL pack for an analysis family
that has no evaluated ranking policy and no evaluated filter condition yet. Each reported
location becomes one unit at the profile's fixed tier, in the review list. No rule of another
family applies, and nothing here can move a unit out of the review list.

An incomplete run keeps the alerts it did report and says that the run was incomplete. An
alert of a rule the profile does not pin is refused: its meaning is not known here.

A detection profile of schema 2 (`sql-injection-v0.2`) also runs Semgrep and Bandit with its
own pinned rules and merges alerts of several tools, but only where a located SQL execution
call contains every one of them (`sql_sites`); any other alert stays a unit of its own. Units
of such a profile are versioned `detection-units-v2`.

A profile whose units are `sql-call-site-v2` (`sql-injection-v0.3`) also joins a Bandit B608
alert on the statement that builds a SQL string to the unit of the one execution call that runs
that string, when the site already holds a CodeQL or Semgrep alert and the string's variable is
bound once and read only there (`sql_sites.locate_sql_strings`). Its units are versioned
`detection-units-v3`; the linked alert keeps its own location and is mapped `explicit_link`.

A schema-2 profile whose units are `path-call-site-v1` or `html-call-site-v1`
(`path-traversal-v0.6`, `cross-site-scripting-py-v0.1`) merges the same way at the calls
`call_sites` locates for its family: file-access calls or HTML-output calls. Only the locator,
the unit's sink kind and the wording of the reason differ (`SiteWording`); nothing is linked.

A schema-1 profile with an evidence pack (`path-traversal-js-v0.3`) runs the pack's queries on the
same database after detection, in a pass of its own (`families.evidence_pass_name`), and rule G6
(`app.triage.path_evidence`) filters the units whose whole path the pack proves chosen by the
server; the units themselves are those of `keep_detected`, unchanged.
"""

from __future__ import annotations

import dataclasses
import json
import os
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

from celery.exceptions import SoftTimeLimitExceeded

from app.core.config import Settings
from app.scanners.acquisition import load_source_texts
from app.scanners.passes import STAGED_RULE_ID
from app.scanners.process import InvokeCallable
from app.scanners.profile import DetectionProfile
from app.scanners.sarif_reader import reader_kwargs
from app.triage.adjudicate import ADJUDICATION_VERSION, REVIEW, RUN_INCOMPLETE
from app.triage.parser_differential import adjudicate_interpretation_pairs
from app.triage.path_barrier_units import adjudicate_barrier_units
from app.triage.path_evidence import adjudicate_server_chosen_paths
from app.triage.reconcile import (
    MappingStatus,
    ReconciledUnit,
    UnitMapping,
    _canonical_id,
    _region,
)
from app.triage.review_scope import apply_review_scope
from app.triage.scoped_review import scope_review_list
from app.triage.sql_text_evidence import adjudicate_sql_texts
from app.triage.sql_value_lists import split_bandit_base, values_step
from app.workflows.scans import call_sites
from app.workflows.scans.analysis import RunPipeline
from app.workflows.scans.classification import Claim, RuleClaim
from app.workflows.scans.results import LanguageResult
from app.workflows.scans.sql_points import (
    CONSUMER_CALL,
    NO_PARTNER,
    SAME_EXPRESSION,
    SAME_POINT_LOCATOR,
    SEVERAL_PARTNERS,
    UNPARSED,
    contains_point,
    parse_modules,
    string_consumer,
)
from app.workflows.scans.sql_sites import LINK_LOCATOR_VERSION as SQL_LINK_LOCATOR
from app.workflows.scans.sql_sites import (
    LINKED,
    SqlSite,
    SqlString,
    locate_all,
    locate_all_strings,
    site_of,
    string_link,
)
from app.workflows.scans.sql_sites import LOCATOR_VERSION as SQL_SITE_LOCATOR

DETECTION_UNIT_VERSION = "detection-units-v1"
# The step under which a member's evidence pass is reported to its own entry point, and the
# prefix of that pass's own name in a composite run (`codeql-evidence-<family>`).
EVIDENCE_STEP = "codeql-evidence"
EVIDENCE_PASS_PREFIX = "codeql-evidence-"
DETECTION_LOCATOR_VERSION = "codeql-reported-location"
KEPT_DECISION = "K10_DETECTED_KEPT"
# Why a unit of such a family stays in the review list: nothing may filter it yet.
NO_FILTER_CONDITION = "no_filter_condition_for_family"
SINK_KIND = "codeql-reported-sink"
_REASON = (
    "CodeQL báo luồng dữ liệu tới vị trí này. Nhóm phân tích này chưa có chính sách xếp hạng và "
    "chưa có điều kiện gạn nào đã được đo, nên cảnh báo được giữ nguyên ở danh sách rà."
)
_INCOMPLETE = " Lượt chạy truy vấn chưa hoàn tất: có thể còn cảnh báo chưa được báo."

DETECTION_UNIT_VERSION_V2 = "detection-units-v2"
SITE_SINK_KIND = "sql-execution-call"
LOCATION_SINK_KIND = "reported-location"
_REASON_SITE = (
    "{tools} báo SQL injection tại lời gọi thực thi truy vấn này; các cảnh báo nằm trong cùng một "
    "lời gọi được gộp thành một mục."
)
_REASON_LOCATION = (
    "{tools} báo SQL injection tại vị trí này. Không xác định được một lời gọi thực thi truy vấn "
    "chứa trọn vùng được báo, nên cảnh báo không được gộp với cảnh báo khác."
)
_REASON_COMMON = (
    " Nhóm phân tích này chưa có chính sách xếp hạng và chưa có điều kiện gạn nào đã được đo, "
    "nên cảnh báo được giữ nguyên ở danh sách rà."
)
_INCOMPLETE_V2 = " Một lượt chạy công cụ của nhóm chưa hoàn tất: có thể còn cảnh báo chưa được báo."
_TOOL_NAMES = {"codeql": "CodeQL", "semgrep": "Semgrep", "bandit": "Bandit"}

DETECTION_UNIT_VERSION_V3 = "detection-units-v3"
# (tool, pinned rule) whose alerts on a string-building statement may be linked to a call.
LINKED_RULES = frozenset({("bandit", "B608")})
# Tools whose alert must already sit at the call for a string alert to join it.
SITE_TOOLS = frozenset({"codeql", "semgrep"})
INSIDE_CALL = "inside_located_call"
SITE_WITHOUT_OTHER_TOOL = "call_has_no_codeql_or_semgrep_alert"
DETECTION_UNIT_VERSION_V4 = "detection-units-v4"
# The unit merge that adds the same-point link of sql_points.py to sql-call-site-v2.
SQL_SAME_POINT_MERGE = "sql-call-site-v3"
_REASON_SAME_POINT = {
    SAME_EXPRESSION: (
        " Cảnh báo Bandit B608 ở dòng {line} được nối vào mục này: nó nằm trong chính vùng mà "
        "{partners} báo, và không có lời gọi thực thi đã định vị nào ở đó."
    ),
    CONSUMER_CALL: (
        " Cảnh báo Bandit B608 ở dòng {line} được nối vào mục này: câu SQL đó chỉ đi vào lời gọi "
        "{callee}, nơi {partners} báo."
    ),
}
_REASON_LOCATION_JOINED = (
    "{tools} báo SQL injection tại vị trí này. Không xác định được lời gọi thực thi truy vấn chứa "
    "trọn vùng được báo; chỉ cảnh báo Bandit cùng điểm được gộp vào."
)
_REASON_LINKED = (
    " Cảnh báo Bandit ở dòng {lines} (câu SQL gán cho `{variable}`) được nối vào mục này: biến đó "
    "chỉ được gán một lần trong phạm vi của nó và chỉ được đọc ở lời gọi này."
)


@dataclasses.dataclass(frozen=True)
class SiteWording:
    """How a merge mode names its located call: sink kind, both reasons, the predicate."""

    sink_kind: str
    reason_site: str
    reason_location: str
    located: str


SQL_WORDING = SiteWording(SITE_SINK_KIND, _REASON_SITE, _REASON_LOCATION, "located_sql_call")
# The merge modes of app.workflows.scans.call_sites, by locator version.
CALL_SITE_WORDING = {
    call_sites.PATH_LOCATOR_VERSION: SiteWording(
        call_sites.SINK_KINDS[call_sites.PATH_LOCATOR_VERSION],
        "{tools} báo path traversal tại lời gọi truy cập tệp này; các cảnh báo nằm trong cùng một "
        "lời gọi được gộp thành một mục.",
        "{tools} báo path traversal tại vị trí này. Không xác định được một lời gọi truy cập tệp "
        "chứa trọn vùng được báo, nên cảnh báo không được gộp với cảnh báo khác.",
        "located_file_call",
    ),
    call_sites.HTML_LOCATOR_VERSION: SiteWording(
        call_sites.SINK_KINDS[call_sites.HTML_LOCATOR_VERSION],
        "{tools} báo cross-site scripting tại lời gọi xuất HTML này; các cảnh báo nằm trong cùng "
        "một lời gọi được gộp thành một mục.",
        "{tools} báo cross-site scripting tại vị trí này. Không xác định được một lời gọi xuất "
        "HTML chứa trọn vùng được báo, nên cảnh báo không được gộp với cảnh báo khác.",
        "located_html_call",
    ),
}

Finding = Mapping[str, Any]
Location = tuple[str | None, tuple[int, int, int, int] | None]


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def keep_detected(
    findings: Sequence[Finding],
    *,
    snapshot_sha256: str,
    family: str,
    rules: Mapping[str, Sequence[str]],
    priority: str,
    complete: bool,
    provenance: Mapping[str, str],
) -> tuple[list[ReconciledUnit], list[dict[str, Any]]]:
    """One unit per reported location, every one kept for review at `priority`.

    `rules` maps each pinned rule ID to its mapped CWEs. `complete` is False when the run that
    produced the findings was partial; the units then say so.
    """
    located: dict[Location, list[Finding]] = {}
    spans: dict[Location, Any] = {}
    for finding in findings:
        if finding["rule_id"] not in rules:
            raise ValueError(f"Unexpected rule in a detection scan: {finding['rule_id']!r}")
        span = _region(finding["reported_region"])
        corners = (
            (span["startLine"], span["startColumn"], span["endLine"], span["endColumn"])
            if span
            else None
        )
        location: Location = (finding["reported_path"], corners)
        located.setdefault(location, []).append(finding)
        spans[location] = span

    kept = [NO_FILTER_CONDITION] if complete else [RUN_INCOMPLETE, NO_FILTER_CONDITION]
    reason = _REASON if complete else _REASON + _INCOMPLETE
    units: list[ReconciledUnit] = []
    assessments: list[dict[str, Any]] = []
    for location in sorted(located, key=lambda key: (key[0] or "", key[1] or ())):
        path, corners = location
        span = spans[location]
        reported = located[location]
        status: MappingStatus = "mapped" if span else "unmapped"
        # The family is part of the identity: another family may report the same place.
        unit_id = _canonical_id(
            {
                "snapshot_sha256": snapshot_sha256,
                "path": path,
                "span": list(corners) if corners else None,
                "detection_family": family,
            }
        )
        mappings: list[UnitMapping] = [
            {
                "raw_id": finding["raw_id"],
                "tool": finding["tool"],
                "mapping_status": status,
                "mapping_method": "exact_span" if span else None,
            }
            for finding in reported
        ]
        units.append(
            {
                "unit_id": unit_id,
                "snapshot_sha256": snapshot_sha256,
                "path": path,
                "sink_span": span,
                "reported_region": dict(reported[0]["reported_region"].items()),
                "argument_role": None,
                "sink_kind": SINK_KIND,
                "callee": None,
                "mapping_status": status,
                "raw_finding_ids": [finding["raw_id"] for finding in reported],
                "tools": ["codeql"],
                "mappings": mappings,
            }
        )
        assessments.append(
            {
                "unit_id": unit_id,
                "priority": priority,
                "decision_id": KEPT_DECISION,
                "matched_conditions": ["detected", *kept],
                "reason": reason,
                "tools": ["codeql"],
                "predicate_values": {"detected": True, "run_complete": complete},
                "unknown_fields": ["priority_policy", "filter_condition"],
                "candidate": {
                    "key": unit_id,
                    "basis": "single_location",
                    "unit_ids": [unit_id],
                    "tools": ["codeql"],
                    "priority": priority,
                },
                "disposition": REVIEW,
                "adjudication": {
                    "version": ADJUDICATION_VERSION,
                    "status": "kept",
                    "rule": None,
                    "rules": [],
                    "kept_because": kept,
                    "reason": reason,
                    "evidence": [],
                },
                "finding_evidence": [
                    {
                        "raw_id": finding["raw_id"],
                        "rule_id": finding["rule_id"],
                        "query": "detection",
                        "mapped_cwes": list(rules[finding["rule_id"]]),
                        "reported_cwes": list(finding["reported_cwes"]),
                        "message": finding["message"],
                    }
                    for finding in reported
                ],
                **provenance,
            }
        )
    return units, assessments


def canonical_rule_id(finding: Finding, config: Mapping[str, Any]) -> str | None:
    """The pinned rule a finding comes from, or None when no pinned definition is known.

    A Semgrep rule ID carries the folder its file was staged in (`r<index>`, see
    `app.scanners.passes`), which names one pinned rule file of the language config; the ID
    after it must be that file's rule ID. Bandit tests and CodeQL queries report their pinned
    IDs as they are.
    """
    rule = finding.get("rule_id")
    if not isinstance(rule, str):
        return None
    if finding.get("tool") != "semgrep":
        return rule
    match = STAGED_RULE_ID.search(rule)
    if match is None:
        return None
    rules = config.get("semgrep_rules") or []
    index = int(match.group(1))
    if index >= len(rules) or rules[index].get("rule_id") != match.group(2):
        return None
    canonical = rules[index].get("canonical_rule_id")
    return canonical if isinstance(canonical, str) else None


def detection_claim(profile: DetectionProfile, language: str) -> Claim:
    """Claims of a schema-2 detection member: its pinned rules, Semgrep IDs canonicalized."""
    rules = profile.rules[language]
    config = profile.configs[language]
    basis = f"pinned_rule_id:{profile.profile_id}"

    def claim(finding: Mapping[str, Any]) -> RuleClaim | None:
        canonical = canonical_rule_id(finding, config)
        if canonical is None or canonical not in rules:
            return None
        return {"verified": True, "mapped_cwes": list(rules[canonical]), "basis": basis}

    return claim


def _site_key(site: SqlSite) -> tuple[Any, ...]:
    span = site["span"]
    return (
        "site",
        site["path"],
        (span["startLine"], span["startColumn"], span["endLine"], span["endColumn"]),
    )


def link_decisions(
    findings: Sequence[Finding],
    *,
    canonical_of: Callable[[Finding], str | None],
    sites: Sequence[SqlSite],
    strings: Sequence[SqlString],
    link_rules: frozenset[tuple[str, str]] = LINKED_RULES,
) -> dict[str, dict[str, Any]]:
    """For every alert of a linked rule: the call it joins (`site`), or why it stays alone.

    An alert inside a located call is merged by containment already. Any other is linked when
    its region is one of the string literals of a statement `sql_sites` links to an execution
    call, and that call already holds an alert of CodeQL or Semgrep.
    """
    site_tools: dict[tuple[Any, ...], set[str]] = {}
    for finding in findings:
        site = site_of(finding["reported_region"], finding["reported_path"], sites)
        if site is not None:
            site_tools.setdefault(_site_key(site), set()).add(str(finding["tool"]))
    decisions: dict[str, dict[str, Any]] = {}
    for finding in findings:
        if (finding["tool"], canonical_of(finding)) not in link_rules:
            continue
        region, path = finding["reported_region"], finding["reported_path"]
        record: dict[str, Any] = {"reason": INSIDE_CALL, "site": None, "string": None}
        if site_of(region, path, sites) is None:
            string, reason = string_link(region, path, strings)
            record.update(reason=reason, string=string)
            if reason == LINKED and string is not None and string["site"] is not None:
                if site_tools.get(_site_key(string["site"]), set()) & SITE_TOOLS:
                    record["site"] = string["site"]
                else:
                    record["reason"] = SITE_WITHOUT_OTHER_TOOL
        decisions[finding["raw_id"]] = record
    return decisions


def keep_detected_v2(
    findings: Sequence[Finding],
    *,
    snapshot_sha256: str,
    family: str,
    rules: Mapping[str, Sequence[str]],
    canonical_of: Callable[[Finding], str | None],
    sites: Sequence[SqlSite],
    priority: str,
    complete: bool,
    provenance: Mapping[str, str],
    strings: Sequence[SqlString] = (),
    link_rules: frozenset[tuple[str, str]] = frozenset(),
    locator: str = SQL_SITE_LOCATOR,
    same_point: bool = False,
    sources: Mapping[str, str] | None = None,
    wording: SiteWording = SQL_WORDING,
) -> tuple[list[ReconciledUnit], list[dict[str, Any]]]:
    """Units of several tools' alerts, every one kept for review at `priority`.

    Alerts whose reported region lies inside one located SQL execution call (the innermost one
    when calls nest) form one unit for that call. Every other alert forms a unit per reported
    location and tool: without a located call there is no evidence that two tools point to the
    same point of execution. A CodeQL unit keeps the identity a CodeQL-only detection unit has
    there. Nothing is ranked or filtered. `canonical_of` names the pinned rule of a finding;
    `rules` maps pinned rules to their mapped CWEs.

    With `link_rules` (units `sql-call-site-v2`), an alert of those rules on a statement that
    builds the SQL string of one execution call joins that call's unit (`link_decisions`);
    `locator` names the version in the unit identity.

    With `same_point` (units `sql-call-site-v3`), an alert of those rules that stays alone after
    that joins the one unit of CodeQL or Semgrep alerts at the same point (`same_point_links`,
    reading `sources`). The unit keeps that unit's identity; every other unit is the v2 unit.

    `sites` may be the located calls of another family (`call_sites`); `wording` then names the
    unit's sink kind, the reasons and the predicate. The default is the SQL wording.
    """
    groups: dict[tuple[Any, ...], list[Finding]] = {}
    places: dict[tuple[Any, ...], tuple[SqlSite | None, Any]] = {}
    canonical: dict[str, str] = {}
    decisions = (
        link_decisions(
            findings, canonical_of=canonical_of, sites=sites, strings=strings, link_rules=link_rules
        )
        if link_rules
        else {}
    )
    linked: dict[str, SqlString] = {}
    key_of: dict[str, tuple[Any, ...]] = {}
    for finding in findings:
        rule = canonical_of(finding)
        if rule is None or rule not in rules:
            raise ValueError(f"Unexpected rule in a detection scan: {finding['rule_id']!r}")
        canonical[finding["raw_id"]] = rule
        region = finding["reported_region"]
        site = site_of(region, finding["reported_path"], sites)
        decision = decisions.get(finding["raw_id"])
        if site is None and decision is not None and decision["site"] is not None:
            site = decision["site"]
            linked[finding["raw_id"]] = decision["string"]
        key: tuple[Any, ...]
        if site is not None:
            span = site["span"]
            corners = (span["startLine"], span["startColumn"], span["endLine"], span["endColumn"])
            key = ("site", site["path"], corners)
            places[key] = (site, span)
        else:
            reported_span = _region(region)
            location = (
                (
                    reported_span["startLine"],
                    reported_span["startColumn"],
                    reported_span["endLine"],
                    reported_span["endColumn"],
                )
                if reported_span
                else None
            )
            # Outside a located call there is no evidence that two tools mean the same point of
            # execution, so each tool keeps its own unit even at an identical region.
            key = ("location", finding["reported_path"], location, finding["tool"])
            places[key] = (None, reported_span)
        groups.setdefault(key, []).append(finding)
        key_of[finding["raw_id"]] = key

    same_points: dict[str, dict[str, Any]] = {}
    if same_point:
        same_points = same_point_links(
            findings,
            key_of=key_of,
            canonical=canonical,
            decisions=decisions,
            sites=sites,
            sources=sources or {},
            link_rules=link_rules,
        )
        for raw_id, record in same_points.items():
            target = record.get("key")
            if target is None:
                continue
            finding = next(f for f in groups[key_of[raw_id]] if f["raw_id"] == raw_id)
            groups[key_of[raw_id]].remove(finding)
            if not groups[key_of[raw_id]]:
                del groups[key_of[raw_id]]
                del places[key_of[raw_id]]
            # After the unit's own alerts, so the unit keeps its reported region.
            groups[target].append(finding)
    joined = {raw_id: r for raw_id, r in same_points.items() if r.get("key") is not None}

    kept = [NO_FILTER_CONDITION] if complete else [RUN_INCOMPLETE, NO_FILTER_CONDITION]
    units: list[ReconciledUnit] = []
    assessments: list[dict[str, Any]] = []
    for key in sorted(groups, key=lambda k: (k[1] or "", k[2] or (), k[0], k[3:])):
        site, span = places[key]
        path = key[1]
        reported = groups[key]
        tools = sorted({str(finding["tool"]) for finding in reported})
        named = ", ".join(_TOOL_NAMES.get(tool, tool) for tool in tools)
        status: MappingStatus
        if site is not None:
            identity: dict[str, Any] = {
                "snapshot_sha256": snapshot_sha256,
                "path": path,
                "call": list(key[2]),
                "detection_family": family,
                "locator": locator,
            }
            status, basis = "mapped", "same_call_site"
            method: Literal["containment", "exact_span"] | None = "containment"
            reason = wording.reason_site.format(tools=named)
            for finding in reported:
                string = linked.get(finding["raw_id"])
                if string is not None:
                    reason += _REASON_LINKED.format(
                        lines=_lines(string["statement"]), variable=string["variable"]
                    )
        else:
            # A CodeQL unit keeps the identity a CodeQL-only unit has here (detection-units-v1).
            identity = {
                "snapshot_sha256": snapshot_sha256,
                "path": path,
                "span": list(key[2]) if key[2] else None,
                "detection_family": family,
            }
            if key[3] != "codeql":
                identity["tool"] = key[3]
            status, basis = "unmapped", "single_location"
            method = "exact_span" if span else None
            reason = (
                _REASON_LOCATION_JOINED
                if any(f["raw_id"] in joined for f in reported)
                else wording.reason_location
            ).format(tools=named)
        for finding in reported:
            joint = joined.get(finding["raw_id"])
            if joint is not None:
                reason += _REASON_SAME_POINT[joint["kind"]].format(
                    line=finding["reported_region"].get("startLine"),
                    partners=", ".join(_TOOL_NAMES.get(t, t) for t in joint["partner_tools"]),
                    callee=(joint.get("consumer") or {}).get("callee"),
                )
        reason += _REASON_COMMON + ("" if complete else _INCOMPLETE_V2)
        unit_id = _canonical_id(identity)
        mappings: list[UnitMapping] = [
            {
                "raw_id": finding["raw_id"],
                "tool": finding["tool"],
                "mapping_status": status,
                "mapping_method": (
                    "explicit_link"
                    if finding["raw_id"] in linked or finding["raw_id"] in joined
                    else method
                ),
            }
            for finding in reported
        ]
        units.append(
            {
                "unit_id": unit_id,
                "snapshot_sha256": snapshot_sha256,
                "path": path,
                "sink_span": span,
                "reported_region": dict(reported[0]["reported_region"].items()),
                "argument_role": None,
                "sink_kind": wording.sink_kind if site is not None else LOCATION_SINK_KIND,
                "callee": site["callee"] if site is not None else None,
                "mapping_status": status,
                "raw_finding_ids": [finding["raw_id"] for finding in reported],
                "tools": tools,
                "mappings": mappings,
            }
        )
        assessments.append(
            {
                "unit_id": unit_id,
                "priority": priority,
                "decision_id": KEPT_DECISION,
                "matched_conditions": ["detected", *kept],
                "reason": reason,
                "tools": tools,
                "predicate_values": {
                    "detected": True,
                    "run_complete": complete,
                    wording.located: site is not None,
                    **(
                        {"linked_sql_string": any(f["raw_id"] in linked for f in reported)}
                        if link_rules
                        else {}
                    ),
                    **(
                        {"same_point_linked": any(f["raw_id"] in joined for f in reported)}
                        if same_point
                        else {}
                    ),
                },
                "unknown_fields": ["priority_policy", "filter_condition"],
                "candidate": {
                    "key": unit_id,
                    "basis": basis,
                    "unit_ids": [unit_id],
                    "tools": tools,
                    "priority": priority,
                },
                "disposition": REVIEW,
                "adjudication": {
                    "version": ADJUDICATION_VERSION,
                    "status": "kept",
                    "rule": None,
                    "rules": [],
                    "kept_because": kept,
                    "reason": reason,
                    "evidence": [],
                },
                "finding_evidence": [
                    {
                        "raw_id": finding["raw_id"],
                        "tool": finding["tool"],
                        "rule_id": finding["rule_id"],
                        "canonical_rule_id": canonical[finding["raw_id"]],
                        "query": "detection",
                        "mapped_cwes": list(rules[canonical[finding["raw_id"]]]),
                        "reported_cwes": list(finding["reported_cwes"]),
                        "message": finding["message"],
                        **_linked_by(linked.get(finding["raw_id"])),
                        **_same_point_record(same_points.get(finding["raw_id"])),
                    }
                    for finding in reported
                ],
                **provenance,
            }
        )
    return units, assessments


def same_point_links(
    findings: Sequence[Finding],
    *,
    key_of: Mapping[str, tuple[Any, ...]],
    canonical: Mapping[str, str],
    decisions: Mapping[str, dict[str, Any]],
    sites: Sequence[SqlSite],
    sources: Mapping[str, str],
    link_rules: frozenset[tuple[str, str]],
) -> dict[str, dict[str, Any]]:
    """For a linked-rule alert outside a located call v2 left alone: the unit it joins, or why not.

    It joins the one unit of CodeQL or Semgrep alerts whose reported region holds its start point
    when neither lies in a located call (`same_expression`), else the one such unit with an alert
    inside the call that consumes its SQL text (`consumer_call`, `sql_points.string_consumer`).
    Several units there, or none, leave it alone with the reason.
    """
    candidates = [
        f
        for f in findings
        if (f["tool"], canonical[f["raw_id"]]) in link_rules
        and site_of(f["reported_region"], f["reported_path"], sites) is None
        and (decisions.get(f["raw_id"]) or {}).get("site") is None
    ]
    if not candidates:
        return {}
    partners: dict[str, list[Finding]] = {}
    for f in findings:
        if f["tool"] in SITE_TOOLS:
            partners.setdefault(f["reported_path"], []).append(f)
    modules = parse_modules(sources, {f["reported_path"] for f in candidates})
    out: dict[str, dict[str, Any]] = {}
    for f in candidates:
        region = f["reported_region"]
        line, column = region.get("startLine") or 0, region.get("startColumn") or 1
        mine = partners.get(f["reported_path"], [])
        same = [
            p
            for p in mine
            if site_of(p["reported_region"], p["reported_path"], sites) is None
            and contains_point(p["reported_region"], line, column)
        ]
        record: dict[str, Any] = {"locator": SAME_POINT_LOCATOR}
        chosen: list[Finding] = []
        if same:
            record["kind"] = SAME_EXPRESSION
            chosen = same
        else:
            module = modules.get(f["reported_path"])
            consumer, why = (
                string_consumer(module, line, column) if module is not None else (None, UNPARSED)
            )
            if consumer is None:
                out[f["raw_id"]] = {**record, "key": None, "reason": why}
                continue
            record.update(kind=CONSUMER_CALL, consumer=consumer)
            chosen = [
                p
                for p in mine
                if contains_point(
                    consumer["span"],
                    p["reported_region"].get("startLine") or 0,
                    p["reported_region"].get("startColumn"),
                )
            ]
        keys = {key_of[p["raw_id"]] for p in chosen}
        if len(keys) != 1:
            reason = NO_PARTNER if not keys else SEVERAL_PARTNERS
            out[f["raw_id"]] = {**record, "key": None, "reason": reason}
            continue
        out[f["raw_id"]] = {
            **record,
            "key": next(iter(keys)),
            "partners": sorted(p["raw_id"] for p in chosen),
            "partner_tools": sorted({str(p["tool"]) for p in chosen}),
            "reason": "linked",
        }
    return out


def _same_point_record(record: Mapping[str, Any] | None) -> dict[str, Any]:
    """What the same-point merge decided for a linked-rule alert: whom it joined, or why not."""
    if record is None:
        return {}
    shown = {k: v for k, v in record.items() if k != "key"}
    return {"same_point": shown}


def _lines(statement: Mapping[str, Any]) -> str:
    start, end = statement["startLine"], statement["endLine"]
    return str(start) if start == end else f"{start}–{end}"


def _linked_by(string: SqlString | None) -> dict[str, Any]:
    """What ties a linked alert to its unit: the assigned variable and its statement."""
    if string is None:
        return {}
    return {
        "linked_by": {
            "locator": SQL_LINK_LOCATOR,
            "variable": string["variable"],
            "statement": dict(string["statement"]),
        }
    }


def scan_language_detection(
    language: str,
    *,
    profile: DetectionProfile,
    family: str,
    settings: Settings,
    source: Path,
    output: Path,
    snapshot_sha256: str,
    run_pipeline_fn: RunPipeline,
    invoke_fn: InvokeCallable,
    files: Sequence[str] = (),
) -> LanguageResult:
    """Run the profile's pinned rules and queries and keep every alert.

    `files` are the snapshot's files; a schema-2 profile reads its Python sources to locate
    SQL execution calls or, for a call-site merge of another family, that family's calls.
    """
    config = profile.configs[language]
    # A merge at the calls of another family (call_sites): the v2 merge with that family's locator.
    call_site_merge = profile.unit_merge if profile.unit_merge in call_sites.SINK_KINDS else None
    merging = call_site_merge is not None or profile.unit_merge in (
        SQL_SITE_LOCATOR,
        SQL_LINK_LOCATOR,
        SQL_SAME_POINT_MERGE,
    )
    linking = profile.unit_merge in (SQL_LINK_LOCATOR, SQL_SAME_POINT_MERGE)
    same_point = profile.unit_merge == SQL_SAME_POINT_MERGE
    pack_version = config["codeql_bundle"][f"{language}_query_pack"]
    pack = settings.codeql_home / f"qlpacks/codeql/{language}-queries/{pack_version}"
    if "codeql_query_pack" in config:
        # The profile's own pinned pack (load_detection_profile checked its bytes).
        pack = profile.root / config["codeql_query_pack"]
    extra: dict[str, Any] = {"bandit": config.get("bandit")} if merging else {}
    # A config that names a SARIF reader has its passes read by it (nothing without the key).
    extra.update(reader_kwargs(config))
    result = run_pipeline_fn(
        scanners=config["scanners"],
        language=language,
        source=source,
        output=output,
        snapshot_sha256=snapshot_sha256,
        repository_root=profile.root,
        semgrep_binary="semgrep",
        codeql_binary="codeql",
        semgrep_version=config["semgrep_version"],
        codeql_version=config["codeql_version"],
        semgrep_rules=config["semgrep_rules"],
        codeql_queries=config["codeql_queries"],
        codeql_query_sha256=config["codeql_query_sha256"],
        javascript_query_pack=pack if language == "javascript" else None,
        python_query_pack=pack if language == "python" else None,
        jobs=config["jobs"],
        timeout_seconds=config["timeout_seconds"],
        codeql_ram_mb=2048,
        max_workers=settings.scanner_workers,
        invoke_fn=invoke_fn,
        **extra,
    )
    units: list[ReconciledUnit] = []
    assessments: list[dict[str, Any]] = []
    provenance = {
        "policy_id": profile.policy_id,
        "policy_version": profile.policy_version,
        "policy_sha256": profile.policy_sha256,
        "spec_sha256": profile.specification_sha256,
        # Rule claims belong to priority profiles; the mapped CWEs are in the manifest.
        "rule_claims_version": "not-applicable",
        "rule_claims_sha256": "",
    }
    sites: list[SqlSite] = []
    strings: list[SqlString] = []
    texts: dict[str, str] = {}
    unparsed: list[str] = []
    if merging and language == "python":
        texts = load_source_texts(source, files, language)
        sites, unparsed = (
            call_sites.locate_all(texts, locator=call_site_merge)
            if call_site_merge is not None
            else locate_all(texts)
        )
        locator: dict[str, Any] = {
            "status": "partial" if unparsed else "completed",
            "raw_findings": len(sites),
        }
        if linking:
            strings = locate_all_strings(texts)
            locator["sql_strings"] = len(strings)
            locator["sql_strings_linked"] = sum(item["reason"] == LINKED for item in strings)
        if unparsed:
            locator["error"] = (
                f"{len(unparsed)} Python file(s) could not be parsed; no call located there"
            )
            # The policy step reads a unit's file state from this list; without it the state
            # is `unknown`, which is never taken as analysed (defect 4).
            locator["unparsed_files"] = sorted(unparsed)
        result.steps["sink-locator"] = locator  # type: ignore[assignment]
    unit_version = (
        DETECTION_UNIT_VERSION_V4
        if same_point
        else DETECTION_UNIT_VERSION_V3
        if linking
        else DETECTION_UNIT_VERSION_V2
        if merging
        else DETECTION_UNIT_VERSION
    )
    # Failed-run alerts go to the caller's existing not-ranked fallback for every profile.
    if merging and result.status != "failed":
        units, assessments = keep_detected_v2(
            result.findings,
            snapshot_sha256=snapshot_sha256,
            family=family,
            rules=profile.rules[language],
            canonical_of=lambda finding: canonical_rule_id(finding, config),
            sites=sites,
            priority=profile.priority,
            complete=result.status == "completed",
            provenance={**provenance, "reconciler_version": unit_version},
            strings=strings,
            link_rules=LINKED_RULES if linking else frozenset(),
            # sql-call-site-v3 keeps the identities of v2: its units are v2's plus same-point links.
            locator=call_site_merge or (SQL_LINK_LOCATOR if linking else SQL_SITE_LOCATOR),
            same_point=same_point,
            sources=texts if same_point else None,
            wording=CALL_SITE_WORDING[call_site_merge] if call_site_merge else SQL_WORDING,
        )
        text_evidence = profile.evidence
        if text_evidence is not None and language in text_evidence.languages:
            # Rule G10 (sql_text_evidence.py) first, the review scope after: a unit the evidence
            # filtered keeps its record wherever its file is, and only a unit still under review
            # can leave the list by scope (scoped_review.py, as for a priority member).
            step = result.steps.get(EVIDENCE_STEP)
            assessments = adjudicate_sql_texts(
                units,
                assessments,
                findings=result.findings,
                evidence_findings=result.evidence_findings,
                evidence_status=step["status"] if step else None,
                complete=result.status == "completed",
                sources=texts,
                rule=text_evidence.rule,
                control_rule=text_evidence.control_rule,
                evidence_rule=text_evidence.evidence_rule,
                filterable_rules=text_evidence.filterable_rules,
                query_sha256=text_evidence.queries,
                evidence_pass=f"{EVIDENCE_PASS_PREFIX}{family}",
                replaced_reason=_REASON_COMMON,
            )
            assessments = scope_review_list(units, assessments, scope=config.get("review_scope"))
        elif profile.value_evidence is not None and language == "python":
            spec = profile.value_evidence
            step = result.steps.get(EVIDENCE_STEP)
            ignored = {
                "PYTHONPATH",
                "PYTHONHOME",
                "VIRTUAL_ENV",
                "CONDA_PREFIX",
                "CONDA_DEFAULT_ENV",
            }
            environment = {
                key: value for key, value in os.environ.items() if key.upper() not in ignored
            }
            elapsed = 0.0
            calls = 0

            def run_pyright(argv: list[str], cwd: Path, timeout: int) -> tuple[int, str]:
                nonlocal calls, elapsed
                remaining = min(timeout, spec.pyright_timeout_seconds - elapsed)
                if remaining <= 0:
                    raise TimeoutError("Pyright time budget exhausted")
                name = f"pyright-values-{calls}"
                calls += 1
                # Only Pyright process time counts, excluding classification and mirror setup.
                started = time.monotonic()
                try:
                    record = invoke_fn(argv, cwd, output, name, remaining, environment)
                finally:
                    elapsed += time.monotonic() - started
                if record["status"] == "timeout":
                    raise TimeoutError("Pyright timed out")
                code = record.get("exit_code")
                if code not in (0, 1) or record["status"] not in {"completed", "failed"}:
                    raise RuntimeError("Pyright failed")
                return code, (output / f"{name}.stdout.log").read_text(encoding="utf-8")

            values = values_step(
                units,
                result.findings,
                result.evidence_findings,
                evidence_status=step["status"] if step else None,
                complete=result.status == "completed",
                source=source,
                work_dir=output,
                spec=spec,
                run=run_pyright,
                reraise=(SoftTimeLimitExceeded,),
            )
            result.steps["sql-values"] = {"status": values.status}
            if values.reason:
                result.steps["sql-values"]["error"] = values.reason
            assessments = scope_review_list(units, assessments, scope=config.get("review_scope"))
            assessments = split_bandit_base(units, assessments, values, version=spec.review_list)
        elif profile.barriers is not None and language in profile.barriers.languages:
            # The family's safety evidence on merged units (path_barrier_units.py): the pinned
            # location ledger decides each baseline location, a unit is filtered only when
            # every alert in it is refuted, and the review scope comes after, as above.
            assessments = adjudicate_barrier_units(
                units,
                assessments,
                findings=result.findings,
                snapshot_sha256=snapshot_sha256,
                baseline_rule=profile.barriers.baseline_rule,
                evidence_rule=profile.barriers.evidence_rule,
                complete=result.status == "completed",
                provenance={**provenance, "reconciler_version": unit_version},
                # A file that did not parse has no located call: its units are never filtered.
                unlocated_files=unparsed,
            )
            assessments = scope_review_list(units, assessments, scope=config.get("review_scope"))
        else:
            # The member's declared review scope (review_scope.py): units in files it leaves out
            # keep their identity and alerts but leave the review list. A config without one
            # keeps every unit.
            assessments = apply_review_scope(units, assessments, scope=config.get("review_scope"))
    elif result.status != "failed":
        units, assessments = keep_detected(
            result.findings,
            snapshot_sha256=snapshot_sha256,
            family=family,
            rules=profile.rules[language],
            priority=profile.priority,
            complete=result.status == "completed",
            provenance={**provenance, "reconciler_version": DETECTION_UNIT_VERSION},
        )
        evidence = profile.evidence
        if evidence is not None and language in evidence.languages:
            step = result.steps.get(EVIDENCE_STEP)
            assessments = adjudicate_server_chosen_paths(
                units,
                assessments,
                findings=result.findings,
                evidence_findings=result.evidence_findings,
                evidence_status=step["status"] if step else None,
                complete=result.status == "completed",
                rule=evidence.rule,
                control_rule=evidence.control_rule,
                evidence_rule=evidence.evidence_rule,
                filterable_rules=evidence.filterable_rules,
                query_sha256=evidence.queries,
                evidence_pass=f"{EVIDENCE_PASS_PREFIX}{family}",
            )
        crosscheck = profile.crosscheck
        if crosscheck is not None and language in crosscheck.languages:
            assessments = adjudicate_interpretation_pairs(
                units,
                assessments,
                findings=result.findings,
                complete=result.status == "completed",
                rule=crosscheck.rule,
                pair_rule=crosscheck.pair_rule,
                query_sha256=config["codeql_query_sha256"],
                detection_pass=f"codeql-{family}",
            )
    _write_json(
        output / "run.json",
        {
            "language": language,
            "status": result.status,
            "steps": result.steps,
            "snapshot_sha256": snapshot_sha256,
            "profile_id": profile.profile_id,
            "profile_sha256": profile.manifest_sha256,
            "scanner_workers": settings.scanner_workers,
            "codeql_query_files": result.codeql_query_files,
            "raw_findings": len(result.findings),
            "unit_count": len(units),
        },
    )
    _write_json(output / "findings.json", result.findings)
    _write_json(output / "units.json", units)
    _write_json(output / "assessments.json", assessments)
    versions = {"codeql": config["codeql_version"]}
    if merging and "semgrep" in config["scanners"]:
        versions["semgrep"] = config["semgrep_version"]
    if merging and "bandit" in config["scanners"]:
        versions["bandit"] = config["bandit"]["version"]
    return LanguageResult(
        language,
        result,
        versions,
        units,
        assessments,
        unit_version=unit_version,
        locator_version=(
            DETECTION_LOCATOR_VERSION
            if not merging
            else (
                call_site_merge
                or (
                    SQL_SAME_POINT_MERGE
                    if same_point
                    else SQL_LINK_LOCATOR
                    if linking
                    else SQL_SITE_LOCATOR
                )
            )
            if language == "python"
            else LOCATION_SINK_KIND
        ),
    )
