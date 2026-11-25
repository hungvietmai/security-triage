"""Rule G10: filter a CWE-89 Python unit whose SQL text two sources prove holds no data.

A unit of Bandit B608 alerts (string-built SQL) is filtered only when every condition holds:

- the member's run and the evidence step completed;
- the unit holds nothing but alerts of a rule the evidence may decide about (B608); a unit that
  also holds a CodeQL or Semgrep alert is never filtered;
- for every alert, `sql_text_proof` proves the reported text with the reason `values_not_data`
  (the one reason that passed the gate of `artifacts/cwe89-values/`; `literals_only` and
  `not_executed` keep the unit);
- the evidence pack's control query reports exactly the expression the proof names; and
- its evidence query reports exactly that expression.

The evidence pack (`rules/codeql/sql-text-evidence-py-v0.1`) states the same claim on CodeQL's own
syntax tree and variable resolution: the values put into the text, and where the text goes. A
missing result of either query keeps the unit: silence is never read as proof. A filtered unit is
never deleted: its alerts, the rule, both proofs and the queries' hashes stay with it. Pure: no
I/O.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence
from typing import Any

from app.triage.adjudicate import FILTERED, REVIEW, RUN_INCOMPLETE
from app.triage.reconcile import _region, normalized_path
from app.triage.sql_text_proof import PROOF_VERSION, VALUES_NOT_DATA, sql_text_proof

SQL_TEXT_ADJUDICATION_VERSION = "adjudicate-v0.9-sql-text"
FILTERED_DECISION = "F8_SQL_TEXT_NOT_DATA"
EVIDENCE_TOOL = "codeql-evidence"

# Reasons a unit stays in the review list.
EVIDENCE_STEP_FAILED = "evidence_step_failed"
RULE_WITHOUT_EVIDENCE = "rule_without_sql_text_evidence"
TEXT_NOT_PROVEN = "sql_text_not_proven"
REASON_DOES_NOT_FILTER = "sql_text_proven_for_a_reason_that_does_not_filter"
TEXT_NOT_EXAMINED = "sql_text_query_did_not_examine_this_text"
TEXT_NOT_CONFIRMED = "sql_text_not_confirmed_by_second_source"
KEPT_REASONS = (
    EVIDENCE_STEP_FAILED,
    RULE_WITHOUT_EVIDENCE,
    TEXT_NOT_PROVEN,
    REASON_DOES_NOT_FILTER,
    TEXT_NOT_EXAMINED,
    TEXT_NOT_CONFIRMED,
)

_KEPT = {
    RUN_INCOMPLETE: "Lượt chạy công cụ của nhóm chưa hoàn tất nên không gạn cảnh báo nào.",
    EVIDENCE_STEP_FAILED: "Bước chạy truy vấn bằng chứng không hoàn tất nên không đối chiếu được.",
    RULE_WITHOUT_EVIDENCE: "Quy tắc gạn của nhóm chỉ xét mục chỉ có cảnh báo Bandit B608; mục này "
    "có cảnh báo của luật hay công cụ khác nên được giữ.",
    TEXT_NOT_PROVEN: "Hệ thống không chứng minh được rằng mọi giá trị đưa vào văn bản SQL này "
    "không phải dữ liệu.",
    REASON_DOES_NOT_FILTER: "Văn bản SQL này được chứng minh theo một lý do chưa được phép gạn "
    "(chỉ gồm hằng, hoặc không được thực thi), nên mục được giữ.",
    TEXT_NOT_EXAMINED: "Truy vấn đối chứng của gói bằng chứng không báo đúng biểu thức này, nên "
    "không đối chiếu được.",
    TEXT_NOT_CONFIRMED: "Hệ thống chứng minh được văn bản SQL này không chứa dữ liệu, nhưng truy "
    "vấn bằng chứng của CodeQL không xác nhận, nên mục được giữ.",
}
_FILTERED_REASON = (
    " Đã gạn khỏi danh sách rà chính: hệ thống chứng minh mọi giá trị đưa vào văn bản SQL ở đây "
    "là hằng, tên gán đúng một lần cho hằng, số hoặc placeholder, và văn bản chỉ đi tới lời gọi; "
    "truy vấn bằng chứng của CodeQL ({evidence_rule}) xác nhận đúng biểu thức đó. Giá trị thật "
    "của truy vấn, nếu có, được truyền riêng. Cảnh báo gốc được giữ để xem lại."
)

Corners = tuple[int, int, int, int]
Place = tuple[str | None, Corners]
Finding = Mapping[str, Any]


def _place(path: str | None, region: Mapping[str, Any] | None) -> Place | None:
    span = _region(region)
    if span is None:
        return None
    return normalized_path(path), (
        span["startLine"],
        span["startColumn"],
        span["endLine"],
        span["endColumn"],
    )


def _evidence_places(
    findings: Sequence[Finding], *, control_rule: str, evidence_rule: str
) -> tuple[set[Place], dict[Place, Finding]]:
    """(places the control query examined, place -> the evidence query's result there)."""
    examined: set[Place] = set()
    proven: dict[Place, Finding] = {}
    for finding in findings:
        place = _place(finding.get("reported_path"), finding.get("reported_region"))
        if place is None:
            continue
        if finding.get("rule_id") == control_rule:
            examined.add(place)
        elif finding.get("rule_id") == evidence_rule:
            proven[place] = finding
    return examined, proven


class _Sources:
    """The unit files' texts, each parsed at most once."""

    def __init__(self, texts: Mapping[str, str]) -> None:
        self.texts = texts
        self.trees: dict[str, ast.Module | None] = {}

    def prove(
        self, path: str | None, region: Mapping[str, Any]
    ) -> tuple[dict[str, Any] | None, str]:
        if path is None:
            return None, "source_not_read"
        text = self.texts.get(path)
        if text is None:
            return None, "source_not_read"
        if path not in self.trees:
            try:
                self.trees[path] = ast.parse(text)
            except (SyntaxError, ValueError, RecursionError):
                self.trees[path] = None
        tree = self.trees[path]
        if tree is None:
            return None, "source_unparsable"
        line = region.get("startLine")
        if not isinstance(line, int):
            return None, "alert_without_a_line"
        column = region.get("startColumn")
        return sql_text_proof(text, line, column if isinstance(column, int) else 1, tree)


def adjudicate_sql_texts(  # noqa: PLR0913
    units: Sequence[Mapping[str, Any]],
    assessments: Sequence[Mapping[str, Any]],
    *,
    findings: Sequence[Finding],
    evidence_findings: Sequence[Finding],
    evidence_status: str | None,
    complete: bool,
    sources: Mapping[str, str],
    rule: str,
    control_rule: str,
    evidence_rule: str,
    filterable_rules: Sequence[str],
    query_sha256: Mapping[str, str],
    evidence_pass: str,
    replaced_reason: str = "",
) -> list[dict[str, Any]]:
    """The detection assessments of `units`, each filtered by rule G10 or kept with its reason.

    `replaced_reason` is the sentence of a detected-and-kept unit that says the family has no
    filter condition; it no longer holds for this member and is taken out of the reason.
    """
    by_raw_id = {finding["raw_id"]: finding for finding in findings}
    examined, proven = _evidence_places(
        evidence_findings, control_rule=control_rule, evidence_rule=evidence_rule
    )
    texts = _Sources(sources)
    decided: list[dict[str, Any]] = []
    for unit, assessment in zip(units, assessments, strict=True):
        if assessment["unit_id"] != unit["unit_id"]:
            raise ValueError("Units and assessments are not in the same order")
        reported = [by_raw_id[raw_id] for raw_id in unit["raw_finding_ids"]]
        canonical = {
            entry["raw_id"]: entry.get("canonical_rule_id")
            for entry in assessment.get("finding_evidence") or []
        }
        proofs: list[dict[str, Any]] = []
        places: list[Place | None] = []
        reason: str | None = None
        if not complete:
            reason = RUN_INCOMPLETE
        elif evidence_status != "completed":
            reason = EVIDENCE_STEP_FAILED
        elif any(canonical.get(finding["raw_id"]) not in filterable_rules for finding in reported):
            reason = RULE_WITHOUT_EVIDENCE
        else:
            for finding in reported:
                proof, why = texts.prove(unit.get("path"), finding.get("reported_region") or {})
                proofs.append(
                    {"raw_id": finding["raw_id"], "proof": proof, "not_proven": why or None}
                )
                places.append(
                    _place(unit.get("path"), proof["expression"]) if proof is not None else None
                )
            if any(entry["proof"] is None for entry in proofs):
                reason = TEXT_NOT_PROVEN
            elif any(entry["proof"]["reason"] != VALUES_NOT_DATA for entry in proofs):
                reason = REASON_DOES_NOT_FILTER
            elif any(place is None or place not in examined for place in places):
                reason = TEXT_NOT_EXAMINED
            elif any(place not in proven for place in places):
                reason = TEXT_NOT_CONFIRMED
        common = {
            "rule": rule,
            "tool": EVIDENCE_TOOL,
            "pass": evidence_pass,
            "control_rule": control_rule,
            "evidence_rule": evidence_rule,
            "query_sha256": dict(query_sha256),
            "evidence_status": evidence_status or "not_run",
            "proof_version": PROOF_VERSION,
            "proofs": proofs,
        }
        predicate_values = {
            **assessment["predicate_values"],
            "evidence_step_completed": evidence_status == "completed",
            "sql_text_proven": bool(proofs) and all(e["proof"] is not None for e in proofs),
            "examined_by_control_query": bool(places)
            and all(place is not None and place in examined for place in places),
            "proven_by_evidence_query": bool(places)
            and all(place is not None and place in proven for place in places),
        }
        base = str(assessment["reason"])
        if replaced_reason:
            base = base.replace(replaced_reason, "")
        if reason is not None:
            text = base + " " + _KEPT[reason]
            decided.append(
                {
                    **assessment,
                    "matched_conditions": ["detected", reason],
                    "reason": text,
                    "predicate_values": predicate_values,
                    "unknown_fields": ["priority_policy"],
                    "disposition": REVIEW,
                    "adjudication": {
                        "version": SQL_TEXT_ADJUDICATION_VERSION,
                        "status": "kept",
                        "rule": None,
                        "rules": [],
                        "kept_because": [reason],
                        "reason": text,
                        "evidence": [],
                        "examined": common,
                    },
                }
            )
            continue
        confirmed = [proven[place] for place in places if place is not None]
        text = base + _FILTERED_REASON.format(evidence_rule=evidence_rule)
        decided.append(
            {
                **assessment,
                "decision_id": FILTERED_DECISION,
                "matched_conditions": ["detected", "sql_text_not_data_proven"],
                "reason": text,
                "predicate_values": predicate_values,
                "unknown_fields": ["priority_policy"],
                "disposition": FILTERED,
                "adjudication": {
                    "version": SQL_TEXT_ADJUDICATION_VERSION,
                    "status": "filtered",
                    "rule": rule,
                    "rules": [rule],
                    "kept_because": [],
                    "reason": text,
                    "evidence": [
                        {
                            **common,
                            "kind": "sql_text_not_data_proven",
                            "evidence_raw_ids": [result["raw_id"] for result in confirmed],
                            "message": confirmed[0].get("message") if confirmed else None,
                            "refuted_raw_ids": list(unit["raw_finding_ids"]),
                        }
                    ],
                },
            }
        )
    return decided
