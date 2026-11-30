"""Before/after report of one scan and its merged SARIF export. Functions take a Session.

"Before" is everything the detection tools reported. "After" is the main review list: the
candidates left once alerts of one call are merged and the candidates that meet a filter
condition of their family are filtered. Filtered candidates stay in the report with the rule
that removed them; the count is not a count of verified false positives.

A scan with several analysis families reports the same counts per family as well; a candidate
belongs to exactly one family.

Two kinds of stored result are counted apart from the alerts, so "before" is not overstated
and nothing is silently dropped:

  evidence results  what a safety-evidence query reported. Such a member links them to the unit
                    next to the detection alert they confirm; they are not alerts of their own.
  unranked alerts   results in no unit, because a single-profile run was incomplete and its
                    member ranked nothing. They are not in the review list; the report counts
                    them and the SARIF export carries them.
"""

import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.features.findings.models import Finding
from app.features.scans.models import Scan, ToolRun
from app.features.sources.models import SourceSnapshot
from app.features.triage.models import LocationUnit, UnitAssessment, UnitFinding
from app.workflows.scans import service
from app.workflows.scans.families import (
    FAMILIES,
    NOT_RANKED_DECISION,
    UNASSIGNED,
    UNRESOLVED_DECISION,
)
from app.workflows.scans.schemas import TIERS

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_TIER_ORDER: dict[str, int] = {tier: index for index, tier in enumerate(TIERS)}
# Candidates the policy ranks below the tiers a reviewer reads first; still in the main list.
_DEMOTED = {"P3", "P4"}
_EVIDENCE_STATES = (
    "refuted",
    "not_refuted",
    "insufficient",
    "unavailable",
    "not_applicable",
    "not_assessed",
)


# The role a safety-evidence member records for each result of its unit ("baseline" or this).
_EVIDENCE_QUERY = "evidence"
_HELD_DECISIONS = (UNRESOLVED_DECISION, NOT_RANKED_DECISION)


def _evidence_results(assessment: UnitAssessment) -> set[str]:
    """Raw IDs of the unit's results that came from an evidence query, as its member recorded."""
    return {
        record["raw_id"]
        for record in assessment.evidence.get("finding_evidence", [])
        if isinstance(record, dict) and record.get("query") == _EVIDENCE_QUERY
    }


def _rows(session: Session, scan: Scan) -> list[tuple[LocationUnit, UnitAssessment]]:
    return [
        (unit, assessment)
        for unit, assessment in session.execute(
            select(LocationUnit, UnitAssessment)
            .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
            .where(*service.result_filters(scan))
            .order_by(LocationUnit.path, LocationUnit.start_line, LocationUnit.unit_key)
        )
    ]


def _candidates(
    scan: Scan,
    rows: list[tuple[LocationUnit, UnitAssessment]],
    alerts: dict[Any, int],
    languages: dict[Any, str],
) -> list[dict[str, Any]]:
    """One record per candidate; units written before candidates existed stand alone.

    Each candidate names the language of its alerts and the member profile that assessed it:
    in a composite scan the member of its family for that language, otherwise the scan's.
    """
    single = service.scan_family(scan)
    members = service.family_members(scan)
    own = scan.config.get("profile_id") or scan.config.get("profile")
    grouped: dict[str, list[tuple[LocationUnit, UnitAssessment]]] = {}
    for unit, assessment in rows:
        grouped.setdefault(unit.candidate_key or unit.unit_key, []).append((unit, assessment))
    candidates = []
    for key, members_of_key in grouped.items():
        first_unit, first = members_of_key[0]
        adjudication = first.evidence.get("adjudication")
        family = first_unit.analysis_family or single
        language = next((languages[u.id] for u, _ in members_of_key if u.id in languages), None)
        member = members.get((family or "", language or ""))
        # Units of one candidate are decided together; "filtered" needs every one. Units of one
        # candidate share a file, so a review scope leaves all of them out or none.
        dispositions = {a.disposition for _, a in members_of_key}
        disposition = next(iter(dispositions)) if len(dispositions) == 1 else "review"
        scope = first.evidence.get("review_scope") if disposition == "out_of_scope" else None
        # A review candidate is a reference only when every unit of it is (bandit-base-list-v1).
        on_reference = disposition == "review" and all(
            a.review_list == "reference" for _, a in members_of_key
        )
        candidates.append(
            {
                "candidate_key": key,
                "basis": (first.evidence.get("candidate") or {}).get("basis", "single_unit"),
                "path": first_unit.path,
                "start_line": first_unit.start_line,
                "sink_kind": first_unit.sink_kind,
                "tools": sorted(
                    {tool for _, a in members_of_key for tool in a.evidence.get("tools", [])}
                ),
                "priority": min(
                    (a.priority for _, a in members_of_key), key=_TIER_ORDER.__getitem__
                ),
                "disposition": disposition,
                "review_list": "reference" if on_reference else None,
                "filter_rule": (adjudication or {}).get("rule"),
                # Every rule whose evidence was complete, not only the first.
                "filter_rules": (adjudication or {}).get("rules")
                or [rule for rule in [(adjudication or {}).get("rule")] if rule],
                "reason": first.reason
                if scope
                else (adjudication or {}).get("reason") or first.reason,
                "unit_ids": [unit.id for unit, _ in members_of_key],
                "raw_alerts": sum(alerts.get(unit.id, 0) for unit, _ in members_of_key),
                "analysis_family": family,
                "cwe": service.family_cwe(family),
                "evidence_state": service.evidence_state(
                    disposition, first.decision_id, adjudication
                ),
                "language": language,
                "profile_id": member["profile_id"] if member else (None if members else own),
                "review_scope": scope,
            }
        )
    candidates.sort(
        key=lambda c: (
            _DISPOSITION_ORDER[c["disposition"]],
            _TIER_ORDER[c["priority"]],
            c["path"] or "",
            c["start_line"] or 0,
            c["candidate_key"],
        )
    )
    return candidates


def _on_review_list(candidate: dict[str, Any]) -> bool:
    return bool(candidate["disposition"] == "review" and candidate["review_list"] != "reference")


def _on_reference_list(candidate: dict[str, Any]) -> bool:
    return bool(candidate["disposition"] == "review" and candidate["review_list"] == "reference")


# The review list first, then what evidence filtered, then what lies outside the review scope.
_DISPOSITION_ORDER = {"review": 0, "filtered": 1, "out_of_scope": 2}


def _scope_files(outside: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Each file outside a review scope, with its candidates, alerts and tools."""
    files: dict[tuple[str, str | None], dict[str, Any]] = {}
    for candidate in outside:
        scope = candidate["review_scope"] or {}
        entry = files.setdefault(
            (candidate["path"] or "", candidate["language"]),
            {
                "path": candidate["path"] or "",
                "language": candidate["language"],
                "scope": scope.get("scope", ""),
                "reason": scope.get("label", ""),
                "candidates": 0,
                "raw_alerts": 0,
                "tools": set(),
            },
        )
        entry["candidates"] += 1
        entry["raw_alerts"] += candidate["raw_alerts"]
        entry["tools"].update(candidate["tools"])
    return [
        {**entry, "tools": sorted(entry["tools"])}
        for _, entry in sorted(files.items(), key=lambda item: (item[0][0], item[0][1] or ""))
    ]


def _by_rule(filtered: list[dict[str, Any]]) -> dict[str, int]:
    """A candidate is counted under every rule that filtered it, so the sum can exceed them."""
    by_rule: dict[str, int] = {}
    for candidate in filtered:
        for rule in candidate["filter_rules"] or ["unspecified"]:
            by_rule[rule] = by_rule.get(rule, 0) + 1
    return by_rule


def _family_reports(
    candidates: list[dict[str, Any]], rows: list[tuple[LocationUnit, UnitAssessment]], scan: Scan
) -> list[dict[str, Any]]:
    single = service.scan_family(scan)
    runs = service.family_members(scan)
    units: dict[str, int] = {}
    evidence: dict[str, int] = {}
    for unit, assessment in rows:
        family = unit.analysis_family or single
        if family is not None:
            units[family] = units.get(family, 0) + 1
            evidence[family] = evidence.get(family, 0) + len(_evidence_results(assessment))
    reports = []
    for name in (*FAMILIES, UNASSIGNED):
        mine = [c for c in candidates if c["analysis_family"] == name]
        # A family a member assessed stays in the report with no candidate: what ran and found
        # nothing (or did not complete) is part of what the scan says.
        if not mine and not any(family == name for family, _ in runs):
            continue
        main = [c for c in mine if _on_review_list(c)]
        reference = [c for c in mine if _on_reference_list(c)]
        filtered = [c for c in mine if c["disposition"] == "filtered"]
        outside = [c for c in mine if c["disposition"] == "out_of_scope"]
        reports.append(
            {
                "family": name,
                "cwe": service.family_cwe(name),
                "label": FAMILIES[name].label if name in FAMILIES else "Chưa xác định nhóm",
                "raw_alerts": sum(c["raw_alerts"] for c in mine),
                "evidence_results": evidence.get(name, 0),
                "detection_alerts": sum(c["raw_alerts"] for c in mine) - evidence.get(name, 0),
                "units": units.get(name, 0),
                "candidates": len(mine),
                "main_list": len(main),
                "filtered": len(filtered),
                "reference": len(reference),
                "out_of_scope": len(outside),
                "out_of_scope_files": _scope_files(outside),
                "main_list_by_priority": {
                    tier: sum(c["priority"] == tier for c in main) for tier in TIERS
                },
                "filtered_by_rule": _by_rule(filtered),
                "evidence_states": {
                    state: count
                    for state in _EVIDENCE_STATES
                    if (count := sum(c["evidence_state"] == state for c in mine))
                },
                "languages": _language_rows(name, mine, runs, scan.config.get("steps") or {}),
            }
        )
    return reports


# Steps that only probe a tool's version; every other step's output feeds the family's units.
# (Steps are listed by exclusion so that a new kind of pass, such as a member's combined
# "detection+evidence" pass, is never left out of what the report says ran.)
PROBE_STEP_KINDS = frozenset({"version"})


def family_steps(
    steps: dict[str, dict[str, dict[str, Any]]], family: str, language: str
) -> list[dict[str, Any]]:
    """The steps of one language that served `family`: what actually ran for it, with its state.

    A composite scan records whom each step serves; a single-profile scan does not, and all its
    steps serve its one family.
    """
    out = []
    for name, step in sorted((steps.get(language) or {}).items()):
        serves = step.get("serves")
        if serves is not None and family not in serves:
            continue
        if step.get("kind") in PROBE_STEP_KINDS or name.endswith("-version"):
            continue
        out.append(
            {
                "name": name,
                "kind": step.get("kind"),
                "status": step.get("status"),
                "raw_findings": step.get("raw_findings"),
            }
        )
    return out


def _language_rows(
    family: str,
    mine: list[dict[str, Any]],
    runs: dict[tuple[str, str], dict[str, Any]],
    steps: dict[str, dict[str, dict[str, Any]]],
) -> list[dict[str, Any]]:
    """The family's counts per language, with that language's member, run state and steps.

    detection_alerts here counts the alerts of the language's candidates; for a family whose
    member stores evidence-query results with its units, those results are counted too.
    """
    languages = sorted(
        {c["language"] for c in mine if c["language"]}
        | {language for name, language in runs if name == family}
    )
    rows = []
    for language in languages:
        theirs = [c for c in mine if c["language"] == language]
        run = runs.get((family, language))
        rows.append(
            {
                "language": language,
                "profile_id": run["profile_id"]
                if run
                else (theirs[0]["profile_id"] if theirs else None),
                "status": run["status"] if run else None,
                "detection_alerts": sum(c["raw_alerts"] for c in theirs),
                "candidates": len(theirs),
                "main_list": sum(_on_review_list(c) for c in theirs),
                "reference": sum(_on_reference_list(c) for c in theirs),
                "filtered": sum(c["disposition"] == "filtered" for c in theirs),
                "out_of_scope": sum(c["disposition"] == "out_of_scope" for c in theirs),
                "steps": family_steps(steps, family, language),
            }
        )
    return rows


def build_report(session: Session, scan: Scan) -> dict[str, Any]:
    rows = _rows(session, scan)
    alerts = {
        unit_id: count
        for unit_id, count in session.execute(
            select(UnitFinding.unit_id, func.count())
            .where(UnitFinding.unit_id.in_([unit.id for unit, _ in rows]))
            .group_by(UnitFinding.unit_id)
        )
    }
    runs = session.scalars(
        select(ToolRun).where(ToolRun.scan_id == scan.id).order_by(ToolRun.language, ToolRun.tool)
    ).all()
    raw_alerts = {
        tool: count
        for tool, count in session.execute(
            select(ToolRun.tool, func.count(Finding.id))
            .join(Finding, Finding.tool_run_id == ToolRun.id)
            .where(ToolRun.scan_id == scan.id)
            .group_by(ToolRun.tool)
        )
    }
    candidates = _candidates(scan, rows, alerts, service.unit_languages(session, scan))
    evidence_results = sum(len(_evidence_results(assessment)) for _, assessment in rows)
    main = [c for c in candidates if _on_review_list(c)]
    filtered = [c for c in candidates if c["disposition"] == "filtered"]
    tools = sorted({tool for c in candidates for tool in c["tools"]})
    return {
        "scan_id": scan.id,
        "status": scan.status,
        "profile": scan.config.get("profile_id") or scan.config.get("profile"),
        "profile_sha256": scan.config.get("profile_sha256"),
        "policy_version": scan.policy_version,
        "reconciler_version": scan.reconciler_version,
        "snapshot": session.get_one(SourceSnapshot, scan.snapshot_id),
        "started_at": scan.started_at,
        "finished_at": scan.finished_at,
        "tool_versions": {
            f"{run.language}/{run.tool}": run.tool_version for run in runs if run.tool_version
        },
        "steps": scan.config.get("steps", {}),
        "raw_alerts": raw_alerts,
        "stages": {
            "raw_alerts": sum(raw_alerts.values()),
            "evidence_results": evidence_results,
            "detection_alerts": sum(raw_alerts.values()) - evidence_results,
            "unranked_alerts": sum(raw_alerts.values()) - sum(alerts.values()),
            "units": len(rows),
            "candidates": len(candidates),
            "main_list": len(main),
            "filtered": len(filtered),
            "reference": sum(_on_reference_list(c) for c in candidates),
            "out_of_scope": sum(c["disposition"] == "out_of_scope" for c in candidates),
            "demoted": sum(c["priority"] in _DEMOTED for c in main),
        },
        "sources": {
            tool: {
                "candidates": sum(tool in c["tools"] for c in candidates),
                # Candidates no other tool reported: what this source alone contributes.
                "only": sum(c["tools"] == [tool] for c in candidates),
            }
            for tool in tools
        },
        "main_list_by_priority": {tier: sum(c["priority"] == tier for c in main) for tier in TIERS},
        "filtered_by_rule": _by_rule(filtered),
        "families": _family_reports(candidates, rows, scan),
        "composition": scan.config.get("composition"),
        "candidates": candidates,
    }


def sarif_positions(session: Session, scan: Scan) -> dict[uuid.UUID, tuple[int, int]]:
    """Each exported finding's run and result index in `build_sarif`'s log, without building it.

    The same rows in the same order as `build_sarif` (findings by language, tool and result index; a
    finding in a unit this scan does not read is skipped), but only their IDs: the comparison needs
    the positions, not the results, and building the whole log read every raw result.
    """
    kept = set(
        session.scalars(
            select(LocationUnit.id)
            .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
            .where(*service.result_filters(scan))
        )
    )
    run_index: dict[tuple[str, str], int] = {}
    results: dict[tuple[str, str], int] = {}
    positions: dict[uuid.UUID, tuple[int, int]] = {}
    for finding_id, language, tool, unit_id in session.execute(
        select(Finding.id, ToolRun.language, ToolRun.tool, UnitFinding.unit_id)
        .join(ToolRun, ToolRun.id == Finding.tool_run_id)
        .outerjoin(UnitFinding, UnitFinding.finding_id == Finding.id)
        .where(ToolRun.scan_id == scan.id)
        .order_by(ToolRun.language, ToolRun.tool, Finding.result_index)
    ):
        if unit_id is not None and unit_id not in kept:
            continue
        key = (language, tool)
        index = run_index.setdefault(key, len(run_index))
        positions[finding_id] = (index, results.get(key, 0))
        results[key] = results.get(key, 0) + 1
    return positions


def build_sarif(
    session: Session,
    scan: Scan,
    positions: dict[uuid.UUID, tuple[int, int]] | None = None,
) -> dict[str, Any]:
    """Every stored result, one run per tool pass, annotated with its candidate and disposition.

    With `positions`, also record for each exported finding its run index and result index in the
    returned log, so another view (the scan comparison) can point at the exact result.

    A filtered candidate's alerts carry a SARIF suppression with the filter reason, so a SARIF
    viewer hides them by default without losing them. An alert also carries its analysis
    family and, when the scan classified it, the CWEs of its pinned rule next to the CWEs the
    tool itself reported.

    A result in no unit is exported too, marked `ranked: false`: an incomplete single-profile
    run ranked nothing, and its alerts must still reach the reader. `resultRole` tells a
    detection alert from the result of a safety-evidence query stored with the same unit; it
    is "unknown" where no member recorded the role (unranked results and units the
    composition holds).
    """
    rows = _rows(session, scan)
    by_unit = {unit.id: (unit, assessment) for unit, assessment in rows}
    evidence_results = {
        (unit.id, raw_id) for unit, assessment in rows for raw_id in _evidence_results(assessment)
    }
    single = service.scan_family(scan)
    found = session.execute(
        select(Finding, ToolRun, UnitFinding.unit_id)
        .join(ToolRun, ToolRun.id == Finding.tool_run_id)
        .outerjoin(UnitFinding, UnitFinding.finding_id == Finding.id)
        .where(ToolRun.scan_id == scan.id)
        .order_by(ToolRun.language, ToolRun.tool, Finding.result_index)
    ).all()
    runs: dict[tuple[str, str], dict[str, Any]] = {}
    for finding, run, unit_id in found:
        if unit_id is not None and unit_id not in by_unit:
            continue
        unit, assessment = by_unit[unit_id] if unit_id is not None else (None, None)
        raw = finding.evidence.get("raw_result", {})
        # The rule table of the original run is not exported, so its indexes would dangle.
        result = {key: value for key, value in raw.items() if key not in {"ruleIndex", "rule"}}
        result["ruleId"] = finding.rule_id
        result.setdefault("message", {"text": finding.message})
        if finding.file_path is not None and finding.start_line is not None:
            region = {
                key: value
                for key, value in {
                    "startLine": finding.start_line,
                    "startColumn": finding.start_column,
                    "endLine": finding.end_line,
                    "endColumn": finding.end_column,
                }.items()
                if value is not None
            }
            # Paths relative to the source root, also for tools that report absolute URIs.
            location = {"artifactLocation": {"uri": finding.file_path}, "region": region}
            result["locations"] = [{"physicalLocation": location}]
        triage: dict[str, Any]
        if unit is None or assessment is None:
            adjudication = None
            # Never ranked, so never filtered: the alert stays for review, with no evidence.
            triage = {
                "candidateKey": None,
                "unitKey": None,
                "priority": None,
                "decisionId": None,
                "disposition": "review",
                "filterRule": None,
                "analysisFamily": single,
                "cwe": service.family_cwe(single),
                "evidenceState": "unavailable",
                "reportedCwes": finding.cwe_ids,
                "ranked": False,
                "resultRole": "unknown",
            }
        else:
            adjudication = assessment.evidence.get("adjudication")
            family = unit.analysis_family or single
            if (unit.id, finding.evidence.get("raw_id")) in evidence_results:
                role = "evidence_query"
            else:
                role = "unknown" if assessment.decision_id in _HELD_DECISIONS else "detection"
            triage = {
                "candidateKey": unit.candidate_key or unit.unit_key,
                "unitKey": unit.unit_key,
                "priority": assessment.priority,
                "decisionId": assessment.decision_id,
                "disposition": assessment.disposition,
                "filterRule": (adjudication or {}).get("rule"),
                "analysisFamily": family,
                "cwe": service.family_cwe(family),
                "evidenceState": service.evidence_state(
                    assessment.disposition, assessment.decision_id, adjudication
                ),
                "reportedCwes": finding.cwe_ids,
                "ranked": True,
                "resultRole": role,
            }
            if assessment.disposition == "out_of_scope":
                triage["reviewScope"] = assessment.evidence.get("review_scope")
            if assessment.review_list is not None:
                triage["reviewList"] = service.review_list_record(
                    assessment.review_list, assessment.evidence.get("review_list")
                )
            # Per-reason adjudication (command-injection-v0.7): this alert's own entry of the
            # candidate's ledger, so the exported result says whether its reason was refuted.
            ledger = (adjudication or {}).get("reasons") or []
            entry = next(
                (r for r in ledger if r.get("raw_id") == finding.evidence.get("raw_id")), None
            )
            if entry is not None:
                triage["reason"] = {
                    "status": entry["status"],
                    "claimFamily": entry["claim_family"],
                    "refutedBy": entry["refuted_by"],
                    "keptBecause": entry["kept_because"],
                }
        classification = finding.evidence.get("classification")
        if classification is not None:
            triage["mappedCwes"] = classification["mapped_cwes"]
            triage["familyStatus"] = classification["family_status"]
            triage["familyBasis"] = classification["family_basis"]
        result["properties"] = {
            **(raw.get("properties") if isinstance(raw.get("properties"), dict) else {}),
            "securityTriage": triage,
        }
        if assessment is not None and assessment.disposition == "filtered":
            result["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": (adjudication or {}).get("reason") or assessment.reason,
                }
            ]
        elif assessment is not None and assessment.disposition == "out_of_scope":
            # Outside the declared review scope: not reviewed, and not evidence against the alert.
            result["suppressions"] = [
                {"kind": "external", "status": "accepted", "justification": assessment.reason}
            ]
        entry = runs.setdefault(
            (run.language, run.tool),
            {
                "tool": {"driver": {"name": run.tool, "version": run.tool_version or "unknown"}},
                "properties": {"language": run.language, "scanId": str(scan.id)},
                "results": [],
            },
        )
        if positions is not None:
            positions[finding.id] = (
                list(runs).index((run.language, run.tool)),
                len(entry["results"]),
            )
        entry["results"].append(result)
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": list(runs.values())}
