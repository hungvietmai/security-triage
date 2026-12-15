"""Scan creation and result queries. Functions take a Session and never touch HTTP concerns."""

import logging
import uuid
from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import ColumnElement, and_, case, exists, false, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.pagination import PageParams, PageResult, paginate
from app.features.findings.models import Finding
from app.features.projects.models import Project
from app.features.scans.models import Scan, ToolRun
from app.features.sources.models import SourceSnapshot
from app.features.triage.models import LocationUnit, UnitAssessment, UnitFinding
from app.scanners.sarif import unanalysed_files
from app.scanners.sources import github_coordinate, npm_coordinate
from app.triage.review_order import EVIDENCE_ORDER, Ranked, order_by_evidence
from app.workflows.data_lifecycle import guard, visibility
from app.workflows.scans.detection import NO_FILTER_CONDITION
from app.workflows.scans.exceptions import (
    ScanNotCancellable,
    ScanNotRetryable,
    SnapshotNotFound,
    SnapshotNotReady,
    UnitNotFound,
)
from app.workflows.scans.families import (
    COMPOSITION_VERSION,
    FAMILIES,
    FAMILY_OF_PROFILE,
    NOT_RANKED,
    NOT_RANKED_DECISION,
    UNASSIGNED,
    UNRESOLVED_DECISION,
)
from app.workflows.scans.lifecycle import CANCELLED
from app.workflows.scans.ordering import order_items
from app.workflows.scans.schemas import (
    TIERS,
    Disposition,
    FamilyName,
    GitHubSource,
    NpmSource,
    ReviewListName,
    ReviewOrder,
    ScanCreate,
    SnapshotSource,
    Tier,
    Tool,
)

logger = logging.getLogger(__name__)

# Queue order for display only (policy: ranking evaluation uses uniform order within a tier).
_QUEUE_ORDER = case(
    {tier: index for index, tier in enumerate(TIERS)}, value=UnitAssessment.priority
)
# Placement order of the unit list (`order=placement`, W5): the review list first, then the
# reference list, then the units outside both (filtered, out of scope). A unit of a scan written
# without lists (NULL) stays on the review list. Display only: membership, dispositions,
# priorities and the queue and evidence orders are not touched.
_PLACEMENT_ORDER = case(
    (
        and_(
            UnitAssessment.disposition == "review",
            or_(UnitAssessment.review_list.is_(None), UnitAssessment.review_list == "review"),
        ),
        0,
    ),
    (
        and_(UnitAssessment.disposition == "review", UnitAssessment.review_list == "reference"),
        1,
    ),
    else_=2,
)
# Profiles whose manifest names the evidence order as the default order of the unit list
# (`"review_order": "evidence-order-v1"`); the test of the profile checks the two agree.
EVIDENCE_ORDER_PROFILES = frozenset({"multi-cwe-v0.14"})


def default_order(scan: Scan) -> ReviewOrder:
    profile = scan.config.get("profile_id") or scan.config.get("profile")
    return "evidence" if profile in EVIDENCE_ORDER_PROFILES else "queue"


def _snapshot_fields(source: NpmSource | GitHubSource) -> dict[str, Any]:
    if isinstance(source, NpmSource):
        return {
            "source_kind": "npm_tarball",
            "source_coordinate": npm_coordinate(source.package, source.version),
            "ecosystem": "npm",
            "package_name": source.package,
            "package_version": source.version,
        }
    return {
        "source_kind": "github_tarball",
        "source_coordinate": github_coordinate(source.owner, source.repo, source.commit),
        "repository_url": f"https://github.com/{source.owner}/{source.repo}",
        "resolved_commit": source.commit,
    }


def _held_snapshot(session: Session, project: Project, snapshot_id: uuid.UUID) -> SourceSnapshot:
    """A snapshot the project already holds, ready to scan (an upload, or a named source)."""
    snapshot = session.get(SourceSnapshot, snapshot_id)
    if snapshot is None or snapshot.project_id != project.id:
        raise SnapshotNotFound()
    if snapshot.status == "failed" and snapshot.source_coordinate is not None:
        snapshot.status, snapshot.error_message = "validating", None  # try the download again
    elif snapshot.status not in ("ready", "validating") or (
        snapshot.status == "validating" and snapshot.source_coordinate is None
    ):
        raise SnapshotNotReady()
    return snapshot


def create_scan(session: Session, project: Project, data: ScanCreate, *, bucket: str) -> Scan:
    """Queue a scan, reusing the project's snapshot of the same named source when one exists.

    A `snapshot` source scans a snapshot the project already holds: an uploaded archive, or a
    named source scanned before (in another mode, for example).
    """
    if isinstance(data.source, SnapshotSource):
        held = _held_snapshot(session, project, data.source.snapshot_id)
        guard.ensure_open_for_scans(session, project, held)
        scan = Scan(snapshot_id=held.id, config={"profile": data.profile})
        session.add(scan)
        session.commit()
        return scan
    fields = _snapshot_fields(data.source)
    # Refused (409) while the project is put away, 404 once it is deleted permanently; the lock
    # it takes also keeps the project from being deleted before the new snapshot is written.
    guard.ensure_open_for_scans(session, project)
    lookup = select(SourceSnapshot).where(
        SourceSnapshot.project_id == project.id,
        SourceSnapshot.source_coordinate == fields["source_coordinate"],
    )
    snapshot = session.scalar(lookup)
    if snapshot is None:
        snapshot_id = uuid.uuid4()
        snapshot = SourceSnapshot(
            id=snapshot_id,
            project_id=project.id,
            bucket=bucket,
            object_key=f"snapshots/{snapshot_id}.tgz",
            status="validating",
            **fields,
        )
        session.add(snapshot)
        try:
            session.flush()
        except IntegrityError:
            # A concurrent request created it first; the unique coordinate makes that one win.
            session.rollback()
            snapshot = session.scalar(lookup)
            if snapshot is None:
                raise
    # Refused while the project, or its snapshot of this source, is archived or in the trash.
    guard.ensure_open_for_scans(session, project, snapshot)
    if snapshot.status == "failed":
        snapshot.status, snapshot.error_message = "validating", None  # try the download again
    scan = Scan(snapshot_id=snapshot.id, config={"profile": data.profile})
    session.add(scan)
    session.commit()
    return scan


# States a user may cancel, and states a scan may be started again from.
CANCELLABLE = ("queued", "running")
RETRYABLE = ("failed", "interrupted", "cancelled")


def cancel_scan(session: Session, scan: Scan, *, now: datetime) -> Scan:
    """Cancel a queued or running scan; its worker's later writes are refused (lifecycle)."""
    changed = session.scalar(
        update(Scan)
        .where(Scan.id == scan.id, Scan.status.in_(CANCELLABLE))
        .values(status="cancelled", finished_at=now, error_message=CANCELLED, lease_expires_at=None)
        .returning(Scan.id)
    )
    session.commit()
    session.refresh(scan)
    if changed is None:
        raise ScanNotCancellable(
            f"Only a queued or running scan can be cancelled; this one is {scan.status}"
        )
    return scan


def retry_scan(session: Session, scan: Scan) -> tuple[Scan, bool]:
    """A new scan of the same snapshot and profile; the existing one if it was already made.

    Returns the retry and whether it was created now (and must be queued). One retry per scan
    (`uq_scan_retry_of`), so a repeated request never makes a second one.
    """
    lookup = select(Scan).where(Scan.retry_of == scan.id)
    existing = session.scalar(lookup)
    if existing is not None:
        return existing, False
    if scan.status not in RETRYABLE:
        raise ScanNotRetryable(
            f"Only a failed, interrupted or cancelled scan can be started again; "
            f"this one is {scan.status}"
        )
    # Refused while anything in its chain is put away, 404 once it was deleted permanently; the
    # shared locks it takes keep the snapshot from being deleted before the retry is written.
    guard.ensure_open_for_retry(session, scan)
    snapshot = session.get_one(SourceSnapshot, scan.snapshot_id)
    if snapshot.status == "failed":
        snapshot.status, snapshot.error_message = "validating", None  # try the download again
    retry = Scan(
        snapshot_id=scan.snapshot_id,
        config={"profile": scan.config.get("profile")},
        retry_of=scan.id,
    )
    session.add(retry)
    try:
        session.commit()
    except IntegrityError:
        # A concurrent request made it first; the unique column makes that one win.
        session.rollback()
        existing = session.scalar(lookup)
        if existing is None:
            raise
        return existing, False
    return retry, True


# Reasons a unit is kept that say the evidence could not be examined at all.
_EVIDENCE_UNAVAILABLE = {"run_incomplete", "evidence_step_failed", NOT_RANKED}
# Reasons that say there was nothing, or not enough, to examine. That includes a flow alert
# whose rule has no evidence query and one the evidence pack's baseline does not report: in
# both cases no evidence about the alert exists, so none was compared with it.
_EVIDENCE_INSUFFICIENT = {
    "no_refuting_evidence",
    # G5 (command-injection-v0.4): no proof for this call, or the pack did not examine it.
    "command_not_proven_constant_or_numeric",
    "construction_query_did_not_examine_this_call",
    "literal_proof_without_second_source",
    "flow_rule_without_evidence_query",
    "evidence_baseline_does_not_report_this_alert",
    # A family that is detected and kept: no filter condition exists, so no evidence either.
    NO_FILTER_CONDITION,
    # G7 (multi-cwe-v0.10): the cross-check could not evaluate the steps, or found no pair.
    "crosscheck_undetermined",
    "not_an_interpretation_pair",
    # Per-reason adjudication (command-injection-v0.7): a reason with no second source, one a
    # constant command does not answer, and one whose rule's claim is not known.
    "argv_proof_not_confirmed_by_semgrep",
    "alert_not_at_the_proven_call",
    # Rule G9 (command-injection-v0.8): the proof holds but the second engine did not confirm.
    "constant_origin_not_confirmed_by_second_source",
    "wildcard_reason_not_refuted_by_a_constant_command",
    "reason_of_unknown_claim",
    # Rule G10 (sql-injection-v0.9): the unit holds an alert the rule does not decide about,
    # the SQL text is not proven, is proven for a reason that may not filter, or the evidence
    # pack did not examine or did not confirm the same expression.
    "rule_without_sql_text_evidence",
    "sql_text_not_proven",
    "sql_text_proven_for_a_reason_that_does_not_filter",
    "sql_text_query_did_not_examine_this_text",
    "sql_text_not_confirmed_by_second_source",
    # constant-scope-v1 (command-injection-py-v0.4): a constant command whose target the proof
    # does not contain.
    "constant_command_target_not_in_evidence",
}
_HELD_DECISIONS = (UNRESOLVED_DECISION, NOT_RANKED_DECISION)


def is_composite(scan: Scan) -> bool:
    """Whether the scan was written by a composite profile (several analysis families)."""
    return bool(scan.config.get("composition"))


def result_filters(scan: Scan) -> list[ColumnElement[bool]]:
    """Units and assessments of exactly the versions this scan was written with.

    A composite scan's units carry their own family's versions, so they are selected by scan
    alone: persistence replaces all of a scan's units in one transaction. A single-profile
    scan may also hold units the composition made for alerts its profile did not rank
    (`families.hold_unranked`); they carry the composition's version.
    """
    if is_composite(scan):
        return [LocationUnit.scan_id == scan.id]
    return [
        LocationUnit.scan_id == scan.id,
        LocationUnit.reconciler_version.in_((scan.reconciler_version, COMPOSITION_VERSION)),
        UnitAssessment.policy_version.in_((scan.policy_version, COMPOSITION_VERSION)),
    ]


def scan_family(scan: Scan) -> str | None:
    """The one family of a single-profile scan, from the profile recorded on the scan."""
    profile = scan.config.get("profile_id") or scan.config.get("profile")
    return FAMILY_OF_PROFILE.get(profile) if isinstance(profile, str) else None


def family_cwe(family: str | None) -> str | None:
    return FAMILIES[family].cwe if family in FAMILIES else None


def evidence_state(disposition: str, decision_id: str, adjudication: dict[str, Any] | None) -> str:
    """What the evidence says about a unit; see `EvidenceState` in the schemas."""
    if adjudication is None:
        return "not_assessed"
    if decision_id == UNRESOLVED_DECISION:
        return "not_applicable"
    if disposition == "filtered":
        return "refuted"
    kept = set(adjudication.get("kept_because") or [])
    if kept & _EVIDENCE_UNAVAILABLE:
        return "unavailable"
    if kept <= _EVIDENCE_INSUFFICIENT:
        return "insufficient"
    return "not_refuted"


def unit_languages(session: Session, scan: Scan) -> dict[uuid.UUID, str]:
    """The language of each unit of the scan: that of the tool run its findings came from.

    A language run makes its own units, so every finding of a unit has the same language.
    """
    rows = session.execute(
        select(UnitFinding.unit_id, ToolRun.language)
        .join(Finding, Finding.id == UnitFinding.finding_id)
        .join(ToolRun, ToolRun.id == Finding.tool_run_id)
        .where(ToolRun.scan_id == scan.id)
        .distinct()
    ).all()
    return {unit_id: language for unit_id, language in rows}


def family_members(scan: Scan) -> dict[tuple[str, str], dict[str, Any]]:
    """(family, language) -> the summary of the member that assessed it, for a composite scan."""
    return {
        (summary["family"], language): summary
        for language, summaries in (scan.config.get("families") or {}).items()
        for summary in summaries
    }


def _empty_counts() -> dict[str, int]:
    return {"units": 0, "review": 0, "filtered": 0, "out_of_scope": 0, "reference": 0, "held": 0}


def _count_bucket(disposition: str, review_list: str | None) -> str:
    """The count a unit adds to: a review unit on the reference list counts as `reference`."""
    return "reference" if disposition == "review" and review_list == "reference" else disposition


def _families(session: Session, scan: Scan) -> list[dict[str, Any]]:
    """The scan's analysis families with their unit counts."""
    counted = session.execute(
        select(
            LocationUnit.analysis_family,
            UnitAssessment.disposition,
            UnitAssessment.review_list,
            UnitAssessment.decision_id,
            func.count(),
        )
        .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
        .where(*result_filters(scan))
        # Grouped by the column itself: PostgreSQL does not accept an expression with bound
        # parameters as the same expression in SELECT and GROUP BY.
        .group_by(
            LocationUnit.analysis_family,
            UnitAssessment.disposition,
            UnitAssessment.review_list,
            UnitAssessment.decision_id,
        )
    ).all()
    single = scan_family(scan)
    counts: dict[str, dict[str, int]] = {}
    for stored, disposition, review_list, decision_id, count in counted:
        held = decision_id in _HELD_DECISIONS
        family = stored or single
        if family is None:
            continue
        entry = counts.setdefault(family, _empty_counts())
        entry["units"] += count
        entry[_count_bucket(disposition, review_list)] += count
        entry["held"] += count if held else 0

    by_language: dict[tuple[str, str], dict[str, int]] = {}
    if scan.config.get("families"):
        languages = unit_languages(session, scan)
        for unit_id, stored, disposition, review_list, decision_id in session.execute(
            select(
                LocationUnit.id,
                LocationUnit.analysis_family,
                UnitAssessment.disposition,
                UnitAssessment.review_list,
                UnitAssessment.decision_id,
            )
            .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
            .where(*result_filters(scan))
        ):
            if stored is None or unit_id not in languages:
                continue
            entry = by_language.setdefault((stored, languages[unit_id]), _empty_counts())
            entry["units"] += 1
            entry[_count_bucket(disposition, review_list)] += 1
            entry["held"] += 1 if decision_id in _HELD_DECISIONS else 0

    recorded: dict[str, dict[str, Any]] = {}
    runs: dict[str, list[dict[str, Any]]] = {}
    for language, summaries in (scan.config.get("families") or {}).items():
        for summary in summaries:
            family = summary["family"]
            ids = {recorded.setdefault(family, summary)["profile_id"], summary["profile_id"]}
            if len(ids) > 1:
                # A member per language: the family as a whole has no single profile.
                recorded[family] = {"profile_id": None, "profile_sha256": None}
            runs.setdefault(family, []).append(
                {
                    "language": language,
                    "status": summary["status"],
                    "error": summary["error"],
                    "raw_findings": summary["raw_findings"],
                    "evidence_steps": summary["evidence_steps"],
                    "profile_id": summary["profile_id"],
                    "profile_sha256": summary["profile_sha256"],
                    **by_language.get((family, language), _empty_counts()),
                }
            )
    if not is_composite(scan) and single is not None and counts:
        recorded[single] = {
            "profile_id": scan.config.get("profile_id") or scan.config.get("profile"),
            "profile_sha256": scan.config.get("profile_sha256"),
        }
    names = [name for name in (*FAMILIES, UNASSIGNED) if name in recorded or name in counts]
    return [
        {
            "family": name,
            "cwe": family_cwe(name),
            "label": FAMILIES[name].label if name in FAMILIES else "Chưa xác định nhóm",
            "profile_id": recorded.get(name, {}).get("profile_id"),
            "profile_sha256": recorded.get(name, {}).get("profile_sha256"),
            "runs": runs.get(name, []),
            **counts.get(name, _empty_counts()),
        }
        for name in names
    ]


def _tool_runs(
    runs: Sequence[ToolRun], read_object: Callable[[str], bytes] | None
) -> list[dict[str, Any]]:
    """Each tool run as read, with the files a partial run's stored SARIF says it skipped."""
    rows = []
    for run in runs:
        files = None
        if run.status == "partial" and run.result_key and read_object is not None:
            try:
                files = unanalysed_files(read_object(run.result_key))
            except Exception:  # the list helps the reader; it is never a reason to fail
                logger.warning("Could not read the stored SARIF of %s", run.result_key)
        rows.append(
            {
                "tool": run.tool,
                "language": run.language,
                "status": run.status,
                "tool_version": run.tool_version,
                "exit_code": run.exit_code,
                "error_message": run.error_message,
                "unanalysed_files": files,
            }
        )
    return rows


def scan_tool_runs(
    session: Session, scan: Scan, *, read_object: Callable[[str], bytes] | None = None
) -> list[dict[str, Any]]:
    """The scan's tool runs by language and tool, a partial run with the files it skipped."""
    return _tool_runs(
        session.scalars(
            select(ToolRun)
            .where(ToolRun.scan_id == scan.id)
            .order_by(ToolRun.language, ToolRun.tool)
        ).all(),
        read_object,
    )


def describe_scan(
    session: Session, scan: Scan, *, read_object: Callable[[str], bytes] | None = None
) -> dict[str, Any]:
    snapshot = session.get_one(SourceSnapshot, scan.snapshot_id)
    runs = scan_tool_runs(session, scan, read_object=read_object)
    counted = session.execute(
        select(UnitAssessment.priority, func.count())
        .join(LocationUnit, LocationUnit.id == UnitAssessment.unit_id)
        .where(*result_filters(scan))
        .group_by(UnitAssessment.priority)
    ).all()
    counts = dict.fromkeys(TIERS, 0) | {priority: count for priority, count in counted}
    # A review unit on the reference list counts as "reference", as in the family counts.
    dispositions: dict[str, int] = {}
    for disposition, review_list, count in session.execute(
        select(UnitAssessment.disposition, UnitAssessment.review_list, func.count())
        .join(LocationUnit, LocationUnit.id == UnitAssessment.unit_id)
        .where(*result_filters(scan))
        .group_by(UnitAssessment.disposition, UnitAssessment.review_list)
    ):
        bucket = _count_bucket(disposition, review_list)
        dispositions[bucket] = dispositions.get(bucket, 0) + count
    return {
        "id": scan.id,
        "project_id": snapshot.project_id,
        "status": scan.status,
        "profile": scan.config.get("profile_id") or scan.config.get("profile"),
        "created_at": scan.created_at,
        "started_at": scan.started_at,
        "finished_at": scan.finished_at,
        "error_message": scan.error_message,
        "worker": scan.worker,
        "lease_expires_at": scan.lease_expires_at,
        "retry_of": scan.retry_of,
        "retried_by": session.scalar(select(Scan.id).where(Scan.retry_of == scan.id)),
        "reconciler_version": scan.reconciler_version,
        "policy_version": scan.policy_version,
        "snapshot": snapshot,
        "tool_runs": runs,
        "unit_counts": counts,
        "disposition_counts": {"review": 0, "filtered": 0, "reference": 0} | dispositions,
        "lifecycle": visibility.scan_lifecycles(session, [scan.id]).get(scan.id),
        "families": _families(session, scan),
        "review_order": default_order(scan),
    }


def _summary(
    scan: Scan,
    unit: LocationUnit,
    *,
    priority: str,
    decision_id: str,
    reason: str,
    tools: list[str],
    disposition: str,
    adjudication: dict[str, Any] | None,
    review_list: dict[str, Any] | None = None,
) -> dict[str, Any]:
    family = unit.analysis_family or scan_family(scan)
    filter_rule = (adjudication or {}).get("rule")
    return {
        "analysis_family": family,
        "cwe": family_cwe(family),
        "evidence_state": evidence_state(disposition, decision_id, adjudication),
        "kept_because": (adjudication or {}).get("kept_because") or [],
        "id": unit.id,
        "unit_key": unit.unit_key,
        "path": unit.path,
        "start_line": unit.start_line,
        "end_line": unit.end_line,
        "start_column": unit.start_column,
        "end_column": unit.end_column,
        "sink_kind": unit.sink_kind,
        "argument_role": unit.argument_role,
        "mapping_status": unit.mapping_status,
        "priority": priority,
        "decision_id": decision_id,
        "reason": reason,
        "tools": tools,
        "disposition": disposition,
        "candidate_key": unit.candidate_key,
        "filter_rule": filter_rule,
        "review_list": review_list,
    }


def list_units(
    session: Session,
    scan: Scan,
    *,
    page: PageParams,
    tier: Tier | None,
    tool: Tool | None,
    disposition: Disposition | None = None,
    review_list: ReviewListName | None = None,
    family: FamilyName | None = None,
    order: ReviewOrder | None = None,
) -> PageResult[dict[str, Any]]:
    """The queue order (P1, P2, U, P3, P4, then unit_key) or the evidence order of the same units.

    Both are total orders, so pages never overlap. `order` None is the scan's default order. The
    evidence order ranks every unit the filters select (`app.triage.review_order`), then cuts the
    page; each unit of such a page says why it has its place.
    """
    statement = (
        select(LocationUnit)
        .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
        .where(*result_filters(scan))
        .order_by(_QUEUE_ORDER, LocationUnit.unit_key)
    )
    if order == "placement":
        # Display order only: the same units, review list first (W5), each group by queue order.
        statement = statement.order_by(None).order_by(
            _PLACEMENT_ORDER, _QUEUE_ORDER, LocationUnit.unit_key
        )
    if family is not None:
        if is_composite(scan):
            statement = statement.where(LocationUnit.analysis_family == family)
        elif family != scan_family(scan):
            # A single-profile scan has one family; its units carry no family of their own.
            statement = statement.where(false())
    if tier is not None:
        statement = statement.where(UnitAssessment.priority == tier)
    if disposition is not None:
        statement = statement.where(UnitAssessment.disposition == disposition)
    if review_list == "reference":
        statement = statement.where(UnitAssessment.review_list == "reference")
    elif review_list == "review":
        # A unit of a scan written without lists (NULL) stays on the review list.
        statement = statement.where(
            UnitAssessment.disposition == "review",
            or_(UnitAssessment.review_list.is_(None), UnitAssessment.review_list == "review"),
        )
    if tool is not None:
        statement = statement.where(
            exists()
            .where(UnitFinding.unit_id == LocationUnit.id)
            .where(Finding.id == UnitFinding.finding_id)
            .where(ToolRun.id == Finding.tool_run_id)
            # A tool's pass on a shared database is its own run, named "<tool>-<family>".
            .where(or_(ToolRun.tool == tool, ToolRun.tool.like(f"{tool}-%")))
        )
    ranked: dict[uuid.UUID, Ranked] = {}
    if (order or default_order(scan)) == "evidence":
        units = session.scalars(statement).all()
        by_id = {unit.id: unit for unit in units}
        ordered = order_by_evidence(order_items(session, units))
        window = ordered[page.offset : page.offset + page.limit]
        ranked = {uuid.UUID(r.item.unit_id): r for r in window}
        result = PageResult(
            items=[by_id[uuid.UUID(r.item.unit_id)] for r in window],
            total=len(ordered),
            limit=page.limit,
            offset=page.offset,
        )
    else:
        result = paginate(session, statement, page)
    assessments = {}
    if result.items:
        # Lists only need tool names; complete trace/evidence JSON is reserved for detail reads.
        assessments = {
            row.unit_id: row
            for row in session.execute(
                select(
                    UnitAssessment.unit_id,
                    UnitAssessment.priority,
                    UnitAssessment.decision_id,
                    UnitAssessment.reason,
                    UnitAssessment.evidence["tools"].label("tools"),
                    UnitAssessment.disposition,
                    UnitAssessment.evidence["adjudication"].label("adjudication"),
                    UnitAssessment.review_list,
                    UnitAssessment.evidence["review_list"].label("review_list_evidence"),
                ).where(UnitAssessment.unit_id.in_([unit.id for unit in result.items]))
            )
        }
    return PageResult(
        items=[
            _summary(
                scan,
                unit,
                priority=assessments[unit.id].priority,
                decision_id=assessments[unit.id].decision_id,
                reason=assessments[unit.id].reason,
                tools=assessments[unit.id].tools or [],
                disposition=assessments[unit.id].disposition,
                adjudication=assessments[unit.id].adjudication,
                review_list=review_list_record(
                    assessments[unit.id].review_list, assessments[unit.id].review_list_evidence
                ),
            )
            | ({"review_order": _order_record(ranked[unit.id])} if unit.id in ranked else {})
            for unit in result.items
        ],
        total=result.total,
        limit=result.limit,
        offset=result.offset,
    )


def review_list_record(
    stored: str | None, evidence: dict[str, Any] | None
) -> dict[str, Any] | None:
    """Read list membership from the column and its provenance from evidence."""
    if stored is None:
        return None
    record = evidence or {}
    return {"list": stored, "version": record.get("version"), "reason": record.get("reason")}


def _order_record(ranked: Ranked) -> dict[str, Any]:
    signals = ranked.signals
    return {
        "version": EVIDENCE_ORDER,
        "position": ranked.position,
        "queue_position": ranked.item.queue_position,
        "data_flow": signals["data_flow"],
        "data_flow_tools": signals["data_flow_tools"],
        "call_site": signals["call_site"],
        "tools": signals["tools"],
        "reason": ranked.reason,
    }


def get_unit(session: Session, scan: Scan, unit_id: uuid.UUID) -> dict[str, Any]:
    row = session.execute(
        select(LocationUnit, UnitAssessment)
        .join(UnitAssessment, UnitAssessment.unit_id == LocationUnit.id)
        .where(LocationUnit.id == unit_id, *result_filters(scan))
    ).one_or_none()
    if row is None:
        raise UnitNotFound()
    unit, assessment = row
    findings = session.execute(
        select(Finding, ToolRun)
        .join(UnitFinding, UnitFinding.finding_id == Finding.id)
        .join(ToolRun, ToolRun.id == Finding.tool_run_id)
        .where(UnitFinding.unit_id == unit.id)
        .order_by(ToolRun.tool, Finding.result_index)
    ).all()
    evidence = assessment.evidence
    return {
        **_summary(
            scan,
            unit,
            priority=assessment.priority,
            decision_id=assessment.decision_id,
            reason=assessment.reason,
            tools=evidence.get("tools", []),
            disposition=assessment.disposition,
            adjudication=evidence.get("adjudication"),
            review_list=review_list_record(assessment.review_list, evidence.get("review_list")),
        ),
        "candidate": evidence.get("candidate"),
        "adjudication": evidence.get("adjudication"),
        "matched_conditions": assessment.matched_conditions,
        "predicate_values": evidence.get("predicate_values", {}),
        "unknown_fields": evidence.get("unknown_fields", []),
        "source_types": evidence.get("source_types", []),
        "shell_state": evidence.get("shell_state"),
        "blocker_proof": evidence.get("blocker_proof"),
        "finding_evidence": evidence.get("finding_evidence", []),
        "policy_id": assessment.policy_id,
        "policy_version": assessment.policy_version,
        "policy_sha256": assessment.policy_sha256,
        "spec_sha256": assessment.spec_sha256,
        "rule_claims_version": assessment.rule_claims_version,
        "rule_claims_sha256": assessment.rule_claims_sha256,
        "reconciler_version": unit.reconciler_version,
        "findings": [
            {
                "id": finding.id,
                # The tool that reported it; a pass on a shared database is named in tool_pass.
                "tool": (finding.evidence.get("classification") or {}).get("tool") or run.tool,
                "language": run.language,
                "raw_id": finding.evidence.get("raw_id"),
                "rule_id": finding.rule_id,
                "raw_rule_id": finding.evidence.get("raw_rule_id"),
                "file_path": finding.file_path,
                "start_line": finding.start_line,
                "end_line": finding.end_line,
                "start_column": finding.start_column,
                "end_column": finding.end_column,
                "message": finding.message,
                "cwe_ids": finding.cwe_ids,
                # The classification is stored next to the tool's own labels, never over them.
                **{
                    key: (finding.evidence.get("classification") or {}).get(key)
                    for key in (
                        "mapped_cwes",
                        "analysis_family",
                        "family_status",
                        "family_basis",
                        "unresolved_reason",
                        "tool_pass",
                    )
                },
                "raw_result": finding.evidence.get("raw_result", {}),
            }
            for finding, run in findings
        ],
    }
