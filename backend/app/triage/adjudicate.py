"""Group units into review candidates and filter the ones a tool proves false; no I/O.

Detection is broad: every alert of every tool becomes part of a unit, and units that point at
the same call form one candidate, so a reviewer sees one item per call however many tools and
argument roles reported it. Filtering is narrow: a candidate leaves the main review list only
when a rule below finds specific evidence that its alerts are false. Missing evidence, a
conflicting flow claim or an incomplete run always keeps the candidate. A filtered candidate is
never deleted: its units, original alerts, the rules and the evidence stay available.

Rules, in the order they are recorded:

  G3  Semgrep CE proves that request data reaches the command only through an assignment in a
      branch that never runs, and every flow another tool reported passes through that branch.
  G1  CodeQL's safety-evidence query no longer reports the flow its default query reported.
  G2  The whole command is a string literal, by this project's proof and by Bandit's rating.
  G4  Semgrep proves the shell command string of a JavaScript call a compile-time constant.
  G5  CodeQL proves the shell command string of a JavaScript call built only from compile-time
      constants and numbers (evidence pack js-0.1, profile command-injection-v0.4).

  G8  The argument list of a Python process call is constant: every element is one string
      literal or sys.executable, by this project's proof (`argv_proof`) and by Semgrep's
      evidence rules element by element (profile command-injection-v0.7, per-reason mode only).

A partial run keeps every candidate, unless the profile scopes it per candidate (partial_runs
"per-candidate-v1", profile command-injection-v0.6). Then the caller passes the files that some
tool or the sink locator did not analyse, and only the local rule G2, whose evidence lies in the
candidate's own call, may act on a candidate whose file every tool analysed. The flow rules
(G1, G3) and the JavaScript rules still need a complete run. An unknown file list keeps all.

Per-reason mode (`per_reason=True`, adjudication "reasons": "per-reason-v1"): every alert of a
candidate is one reason the tools give, and each reason gets its own status in a ledger:
refuted by a named rule's evidence, refuted under the profile's declared assumption, open,
contradicted by another tool's evidence, or not checked because data is missing. A candidate
leaves the main list only when every reason is refuted. Flow claims are refuted only by flow
evidence (G1, G3); pattern claims only by a proof that the command is constant (G2, G8). A
constant proof at a call where a flow claim stays unrefuted is a contradiction, and keeps it.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Literal

from app.triage.argv_proof import semgrep_confirms
from app.triage.reconcile import _canonical_id, _region, contains, normalized_path
from app.triage.types import Span

ADJUDICATION_VERSION = "adjudicate-v0.3"
# Recorded instead when the construction evidence of command-injection-v0.4 is configured, so the
# decisions of every older profile keep their version and their bytes.
CONSTRUCTION_ADJUDICATION_VERSION = "adjudicate-v0.4"
# Recorded when a profile scopes partial runs per candidate (command-injection-v0.6).
PER_CANDIDATE_ADJUDICATION_VERSION = "adjudicate-v0.5-per-candidate"
# Recorded when a profile adjudicates reason by reason (command-injection-v0.7).
PER_REASON_ADJUDICATION_VERSION = "adjudicate-v0.7-per-reason"
# Recorded when a per-reason profile also asks for the constant-origin proof (rule G9).
ORIGIN_ADJUDICATION_VERSION = "adjudicate-v0.8-constant-origin"
Disposition = Literal["review", "filtered"]
REVIEW: Disposition = "review"
FILTERED: Disposition = "filtered"

# Filter rules. Each names the tool whose output is the evidence.
SEMGREP_DEAD_BRANCH = "G3_SEMGREP_DEAD_BRANCH"
CODEQL_SAFETY_EVIDENCE = "G1_CODEQL_SAFETY_EVIDENCE"
LITERAL_COMMAND = "G2_LITERAL_COMMAND"
JS_CONSTANT_COMMAND = "G4_JS_CONSTANT_COMMAND"
JS_CONSTANT_OR_NUMERIC_COMMAND = "G5_JS_CONSTANT_OR_NUMERIC_COMMAND"
CONSTANT_ARGV = "G8_CONSTANT_ARGV"
CONSTANT_ORIGIN = "G9_CONSTANT_ORIGIN"
# Reasons a candidate stays in the main list, recorded so a reviewer sees what was missing.
RUN_INCOMPLETE = "run_incomplete"
NO_EVIDENCE = "no_refuting_evidence"
EVIDENCE_STEP_FAILED = "evidence_step_failed"
FLOW_STILL_REPORTED = "evidence_query_still_reports_flow"
FLOW_WITHOUT_EVIDENCE_QUERY = "flow_rule_without_evidence_query"
EVIDENCE_QUERY_MISMATCH = "evidence_baseline_does_not_report_this_alert"
INDEPENDENT_FLOW_CLAIM = "independent_flow_claim"
LITERAL_WITHOUT_SECOND_SOURCE = "literal_proof_without_second_source"
FLOW_NOT_THROUGH_DEAD_CODE = "reported_flow_avoids_the_dead_branch"
FLOW_WITHOUT_TRACE = "flow_claim_without_a_trace_to_check"
CALL_NOT_EXAMINED = "construction_query_did_not_examine_this_call"
COMMAND_NOT_PROVEN = "command_not_proven_constant_or_numeric"
PROOF_CONTRADICTED = "construction_proof_contradicted_by_flow_claim"
CLAIM_UNRESOLVED = "construction_proof_with_unresolved_claim"
FILE_NOT_ANALYSED = "candidate_file_not_analysed_by_every_tool"
# Per-reason mode (command-injection-v0.7).
CONSTANT_PROOF_CONTRADICTED = "constant_proof_contradicted_by_flow_claim"
ARGV_NOT_CONFIRMED = "argv_proof_not_confirmed_by_semgrep"
# Rule G8 refutes an alert only when it is reported exactly at the call the proof is
# about: an alert inside the call but elsewhere (a nested call, a keyword) is not
# the proven command's (candidate int2, S8).
ALERT_NOT_AT_PROVEN_CALL = "alert_not_at_the_proven_call"
ORIGIN_NOT_CONFIRMED = "constant_origin_not_confirmed_by_second_source"
WILDCARD_NOT_REFUTED = "wildcard_reason_not_refuted_by_a_constant_command"
CLAIM_NOT_CLASSIFIED = "reason_of_unknown_claim"
# Ledger statuses of one reason.
REASON_REFUTED = "refuted"
REASON_REFUTED_UNDER_ASSUMPTION = "refuted_under_assumption"
REASON_OPEN = "open"
REASON_CONTRADICTED = "contradicted"
REASON_NOT_CHECKED = "not_checked"
_REFUTED_STATUSES = frozenset({REASON_REFUTED, REASON_REFUTED_UNDER_ASSUMPTION})
# Bandit B607: the program is found through the executable search path. A literal program
# answers the data-injection reading of it; the search path itself is trusted by assumption A1.
_PARTIAL_PATH_TEST = "B607"
# Bandit B609: a wildcard in a shell command; a constant command does not answer it.
_WILDCARD_TEST = "B609"

# Bandit tests that rate a call LOW exactly when its command argument is a string literal
# (bandit/plugins/injection_shell.py, _evaluate_shell_call).
_BANDIT_LITERAL_TESTS = frozenset({"B602", "B605"})
# Calls whose first argument is the whole shell command. With spawn or execFile a constant
# program still takes arguments, so a constant first argument proves nothing there.
_SHELL_STRING_SINKS = frozenset({"child_process.exec", "child_process.execSync"})
_TIER_ORDER = {"P1": 0, "P2": 1, "U": 2, "P3": 3, "P4": 4}

_REASONS = {
    SEMGREP_DEAD_BRANCH: "Đã gạn khỏi danh sách rà chính: Semgrep chứng minh phép gán đưa dữ liệu "
    "đầu vào tới lệnh này nằm trong nhánh không bao giờ chạy (điều kiện là phép so sánh số nguyên "
    "hằng). Luật đối chứng của Semgrep có báo luồng tới lệnh, luật có bằng chứng không còn báo, "
    "và mọi đường đi mà công cụ khác báo đều đi qua nhánh đó. Cảnh báo gốc được giữ để xem lại.",
    CODEQL_SAFETY_EVIDENCE: "Đã gạn khỏi danh sách rà chính: truy vấn gốc của CodeQL có báo luồng "
    "tới lời gọi này, nhưng truy vấn có bằng chứng an toàn ({evidence_rule}) không còn báo luồng "
    "nào. Không công cụ nào khác khẳng định luồng dữ liệu ở đây; các cảnh báo còn lại chỉ bắt "
    "mẫu cú pháp. Cảnh báo gốc được giữ để xem lại.",
    LITERAL_COMMAND: "Đã gạn khỏi danh sách rà chính: toàn bộ lệnh là chuỗi hằng theo hai nguồn "
    "độc lập (chứng minh whole_command_literal_v1 của hệ thống và Bandit xếp lời gọi ở mức LOW "
    "dành cho đối số lệnh là hằng). Không công cụ nào khẳng định luồng dữ liệu tới lệnh. Cảnh "
    "báo gốc được giữ để xem lại.",
    JS_CONSTANT_COMMAND: "Đã gạn khỏi danh sách rà chính: luật bằng chứng của Semgrep chứng minh "
    "chuỗi lệnh của lời gọi này là hằng lúc biên dịch (kể cả khi lệnh được truyền qua biến), và "
    "lời gọi nhận toàn bộ lệnh trong một chuỗi (exec, execSync). Không công cụ nào khẳng định "
    "luồng dữ liệu tới lệnh; cảnh báo còn lại chỉ bắt mẫu cú pháp. Cảnh báo gốc được giữ để xem "
    "lại.",
    JS_CONSTANT_OR_NUMERIC_COMMAND: "Đã gạn khỏi danh sách rà chính: truy vấn bằng chứng của "
    "CodeQL ({evidence_rule}) chứng minh mọi phần của chuỗi lệnh của lời gọi này chỉ là hằng lúc "
    "biên dịch hoặc giá trị số, kể cả giá trị đi qua biến, hàm cục bộ và các phép duyệt mảng; "
    "lời gọi nhận toàn bộ lệnh trong một chuỗi (exec, execSync). Không công cụ nào khẳng định "
    "luồng dữ liệu tới lệnh; cảnh báo còn lại chỉ bắt mẫu cú pháp. Cảnh báo gốc được giữ để xem "
    "lại.",
    CONSTANT_ARGV: "Đã gạn khỏi danh sách rà chính: danh sách đối số của lời gọi này là hằng. Mọi "
    "phần tử là chuỗi hằng hay sys.executable, theo hai nguồn độc lập: chứng minh constant_argv_v1 "
    "của hệ thống và luật bằng chứng của Semgrep, xét từng phần tử. Mọi lý do mà các công cụ báo "
    "tại lời gọi đều đã bị bác bỏ; không công cụ nào khẳng định luồng dữ liệu tới lệnh. Lý do "
    "'chương trình tìm qua PATH' (Bandit B607) được trả lời bằng tên chương trình là hằng, với giả "
    "định A1: môi trường chạy là tin cậy. Cảnh báo gốc được giữ để xem lại.",
    CONSTANT_ORIGIN: "Đã gạn khỏi danh sách rà chính: lệnh của lời gọi này chỉ gồm hằng, theo hai "
    "nguồn độc lập. Hệ thống chứng minh (const-origin-v1) mọi phần của lệnh là chuỗi hay số viết "
    "sẵn, hoặc là tên được gán đúng một lần cho giá trị như vậy; Joern, trên đồ thị mã của riêng "
    "nó, xác nhận cùng lời gọi và không thấy tham số nào của hàm bao quanh đi tới lệnh. Mọi lý do "
    "mà các công cụ báo tại lời gọi đều đã bị bác bỏ; không công cụ nào khẳng định luồng dữ liệu "
    "tới lệnh. Lý do 'chương trình tìm qua PATH' (Bandit B607), nếu có, được trả lời với giả định "
    "A1: môi trường chạy là tin cậy. Cảnh báo gốc được giữ để xem lại.",
}
_KEPT = {
    RUN_INCOMPLETE: "Lượt quét chưa hoàn tất nên không gạn cảnh báo nào.",
    NO_EVIDENCE: "Không có bằng chứng cụ thể cho thấy đây là cảnh báo sai.",
    EVIDENCE_STEP_FAILED: "Bước chạy truy vấn bằng chứng không hoàn tất nên không đối chiếu được.",
    FLOW_STILL_REPORTED: "Truy vấn có bằng chứng an toàn vẫn báo luồng tới lời gọi này.",
    FLOW_WITHOUT_EVIDENCE_QUERY: "Có luồng do một truy vấn CodeQL chưa có truy vấn bằng chứng "
    "tương ứng báo.",
    EVIDENCE_QUERY_MISMATCH: "Truy vấn đối chứng của gói bằng chứng không báo cảnh báo CodeQL "
    "này, nên không thể đối chiếu.",
    INDEPENDENT_FLOW_CLAIM: "Một công cụ khác vẫn khẳng định luồng dữ liệu tới lời gọi này.",
    LITERAL_WITHOUT_SECOND_SOURCE: "Hệ thống chứng minh được lệnh là hằng nhưng chưa có nguồn "
    "thứ hai xác nhận, nên chỉ hạ ưu tiên.",
    FLOW_NOT_THROUGH_DEAD_CODE: "Semgrep thấy luồng tới lệnh chỉ qua nhánh không bao giờ chạy, "
    "nhưng một đường đi do công cụ khác báo không đi qua nhánh đó.",
    FLOW_WITHOUT_TRACE: "Semgrep thấy luồng tới lệnh chỉ qua nhánh không bao giờ chạy, nhưng một "
    "công cụ khác khẳng định luồng mà không kèm đường đi để đối chiếu.",
    CALL_NOT_EXAMINED: "Truy vấn đối chứng của gói bằng chứng CodeQL không nhận ra lời gọi này "
    "(vị trí không khớp đúng lời gọi đã định vị), nên không đối chiếu được.",
    COMMAND_NOT_PROVEN: "Truy vấn bằng chứng của CodeQL không chứng minh được chuỗi lệnh chỉ gồm "
    "hằng và giá trị số.",
    PROOF_CONTRADICTED: "CodeQL chứng minh chuỗi lệnh chỉ gồm hằng và giá trị số, nhưng một "
    "công cụ khác vẫn khẳng định luồng dữ liệu tới lời gọi này; hai kết quả mâu thuẫn nên giữ "
    "lại.",
    CLAIM_UNRESOLVED: "CodeQL chứng minh chuỗi lệnh chỉ gồm hằng và giá trị số, nhưng chưa xác "
    "định được luật của một cảnh báo khác tại lời gọi này khẳng định gì, nên giữ lại.",
    FILE_NOT_ANALYSED: "Lượt quét chạy dở và một công cụ (hoặc bộ định vị lời gọi) không phân tích "
    "được chính tệp này, nên không gạn.",
    CONSTANT_PROOF_CONTRADICTED: "Hệ thống chứng minh lệnh là hằng, nhưng một công cụ khẳng định "
    "luồng dữ liệu tới lời gọi này và luồng đó chưa bị bác bỏ; hai kết quả mâu thuẫn nên giữ lại.",
    ARGV_NOT_CONFIRMED: "Hệ thống chứng minh danh sách đối số là hằng, nhưng luật bằng chứng của "
    "Semgrep không xác nhận đủ từng phần tử, nên chưa có nguồn thứ hai.",
    ALERT_NOT_AT_PROVEN_CALL: "Hệ thống chứng minh danh sách đối số của một lời gọi là hằng, nhưng "
    "cảnh báo này không được báo đúng ở lời gọi đó (nó nằm trong một đối số hay một lời gọi lồng "
    "nhau), nên chứng minh không được dùng để gạn nó.",
    ORIGIN_NOT_CONFIRMED: "Hệ thống chứng minh lệnh chỉ gồm hằng, nhưng nguồn thứ hai (Joern) "
    "không xác nhận lời gọi này, nên chưa đủ hai nguồn để gạn.",
    WILDCARD_NOT_REFUTED: "Một lý do báo là ký tự đại diện trong lệnh shell (Bandit B609); lệnh "
    "hằng không trả lời lý do này.",
    CLAIM_NOT_CLASSIFIED: "Chưa xác định được luật của một cảnh báo tại lời gọi này khẳng định gì, "
    "nên lý do của nó còn mở.",
}
_PARTIAL_SCOPE_NOTE = (
    " Lượt quét chạy dở, nhưng mọi công cụ và bộ định vị lời gọi đã phân tích tệp này; chỉ quy tắc "
    "cục bộ G2, với bằng chứng nằm trong chính lời gọi, được áp dụng."
)

Location = tuple[str | None, tuple[int, int, int, int]]
DeadLines = tuple[str | None, int, int]
Finding = Mapping[str, Any]
# (evidence records when the rule filters, otherwise None; reasons it did not filter)
Verdict = tuple[list[dict[str, Any]] | None, list[str]]


def _location(finding: Finding) -> Location | None:
    span = _region(finding.get("reported_region"))
    if span is None:
        return None
    corners = (span["startLine"], span["startColumn"], span["endLine"], span["endColumn"])
    return normalized_path(finding.get("reported_path")), corners


def candidate_identity(unit: Mapping[str, Any]) -> tuple[str, str]:
    """(key, basis): units mapped to one call share a key; anything unmapped stays alone."""
    span, path = unit.get("sink_span"), unit.get("path")
    if span is not None and path is not None:
        identity = {"snapshot_sha256": unit["snapshot_sha256"], "path": path, "sink_span": span}
        return _canonical_id(identity), "same_call_site"
    return unit["unit_id"], "unmatched_location"


def codeql_evidence_index(
    findings: Sequence[Finding],
    *,
    baseline_rule: str,
    evidence_rule: str,
) -> dict[str, set[Location]]:
    """Alert locations of the evidence pack's control query and of its evidence query."""
    index: dict[str, set[Location]] = {"baseline": set(), "evidence": set()}
    for finding in findings:
        location = _location(finding)
        if location is None:
            continue
        if finding.get("rule_id") == baseline_rule:
            index["baseline"].add(location)
        elif finding.get("rule_id") == evidence_rule:
            index["evidence"].add(location)
    return index


def semgrep_evidence_index(
    findings: Sequence[Finding],
    *,
    baseline_rule: str,
    evidence_rule: str,
    dead_code_rule: str,
) -> dict[str, Any]:
    """Command locations the control and evidence rules report, and the lines of dead assignments.

    Semgrep prefixes a rule ID with the path of its staged file, so rules match by suffix.
    """
    index: dict[str, Any] = {"baseline": set(), "evidence": set(), "dead": set()}
    for finding in findings:
        location = _location(finding)
        rule = str(finding.get("rule_id") or "").rsplit(".", 1)[-1]
        if location is None:
            continue
        if rule == baseline_rule:
            index["baseline"].add(location)
        elif rule == evidence_rule:
            index["evidence"].add(location)
        elif rule == dead_code_rule:
            path, (start_line, _, end_line, _) = location
            index["dead"].add((path, start_line, end_line))
    return index


def constant_evidence_index(findings: Sequence[Finding], *, rule: str) -> set[Location]:
    """Call locations whose command string the constant-command evidence rule reports."""
    found: set[Location] = set()
    for finding in findings:
        location = _location(finding)
        if location is not None and str(finding.get("rule_id") or "").rsplit(".", 1)[-1] == rule:
            found.add(location)
    return found


def _bandit_literal(finding: Finding) -> bool | None:
    """True/False for a Bandit shell test's literal classification; None for any other alert."""
    if finding.get("tool") != "bandit" or finding.get("rule_id") not in _BANDIT_LITERAL_TESTS:
        return None
    properties = finding.get("raw_result", {}).get("properties", {})
    return bool(isinstance(properties, dict) and properties.get("issue_severity") == "LOW")


def _codeql_rule(
    codeql: Sequence[Finding], other_flow: Sequence[str], evidence: Mapping[str, Any] | None
) -> Verdict:
    """G1: every CodeQL flow at the call is one the evidence query no longer reports."""
    if not codeql or evidence is None:
        return None, []
    if evidence["status"] != "completed":
        return None, [EVIDENCE_STEP_FAILED]
    baseline_rules = set(evidence["baseline_rules"])
    locations = evidence["locations"]
    if any(finding.get("rule_id") not in baseline_rules for finding in codeql):
        return None, [FLOW_WITHOUT_EVIDENCE_QUERY]
    if any(_location(finding) not in locations["baseline"] for finding in codeql):
        return None, [EVIDENCE_QUERY_MISMATCH]
    if any(_location(finding) in locations["evidence"] for finding in codeql):
        return None, [FLOW_STILL_REPORTED]
    if other_flow:
        return None, [INDEPENDENT_FLOW_CLAIM]
    record = {
        "rule": CODEQL_SAFETY_EVIDENCE,
        "tool": evidence["tool"],
        "tool_version": evidence["tool_version"],
        "kind": "safety_evidence_query_removed_every_flow",
        "baseline_rules": sorted(baseline_rules),
        "evidence_rule": evidence["evidence_rule"],
        "refuted_raw_ids": sorted(finding["raw_id"] for finding in codeql),
        "query_sha256": dict(evidence["query_sha256"]),
    }
    return [record], []


def _trace_lines(finding: Finding) -> list[set[tuple[str | None, int]]]:
    """(path, line) of every step, one set per reported path of a flow alert."""
    traces = []
    flows = finding.get("raw_result", {}).get("codeFlows")
    for flow in flows if isinstance(flows, list) else []:
        threads = flow.get("threadFlows") if isinstance(flow, dict) else None
        for thread in threads if isinstance(threads, list) else []:
            steps = set()
            locations = thread.get("locations") if isinstance(thread, dict) else None
            for step in locations if isinstance(locations, list) else []:
                physical = step.get("location", {}).get("physicalLocation", {})
                span = _region(physical.get("region"))
                if span is not None:
                    path = normalized_path(physical.get("artifactLocation", {}).get("uri"))
                    steps.add((path, span["startLine"]))
            traces.append(steps)
    return traces


def _semgrep_rule(
    calls: Sequence[tuple[str, Span]],
    flow_claims: Sequence[Finding],
    evidence: Mapping[str, Any] | None,
    codeql_reasons: Sequence[str],
) -> Verdict:
    """G3: request data reaches the command only through a branch that never runs."""
    if evidence is None or not calls:
        return None, []
    if evidence["status"] != "completed":
        return None, [EVIDENCE_STEP_FAILED]
    locations = evidence["locations"]

    def at_call(found: set[Location]) -> bool:
        return any(
            path == call_path
            and contains(
                span,
                {"startLine": a, "startColumn": b, "endLine": c, "endColumn": d},
            )
            for path, (a, b, c, d) in found
            for call_path, span in calls
        )

    if not at_call(locations["baseline"]) or at_call(locations["evidence"]):
        return None, []
    # A CodeQL evidence query that models constant branches and still reports the flow
    # contradicts the claim; a failed evidence step leaves it unchecked.
    blocked = [r for r in codeql_reasons if r in {FLOW_STILL_REPORTED, EVIDENCE_STEP_FAILED}]
    if blocked:
        return None, blocked
    dead: set[DeadLines] = locations["dead"]
    crossed = []
    for claim in flow_claims:
        traces = _trace_lines(claim)
        if not traces:
            return None, [FLOW_WITHOUT_TRACE]
        for steps in traces:
            if not any(
                path == dead_path and first <= line <= last
                for path, line in steps
                for dead_path, first, last in dead
            ):
                return None, [FLOW_NOT_THROUGH_DEAD_CODE]
        crossed.append(claim["raw_id"])
    record = {
        "rule": SEMGREP_DEAD_BRANCH,
        "tool": evidence["tool"],
        "tool_version": evidence["tool_version"],
        "kind": "request_flow_only_through_a_branch_that_never_runs",
        "baseline_rule": evidence["baseline_rule"],
        "evidence_rule": evidence["evidence_rule"],
        "dead_code_rule": evidence["dead_code_rule"],
        "dead_lines": sorted(
            [path, first, last] for path, first, last in dead if any(path == p for p, _ in calls)
        ),
        "flows_through_dead_code": sorted(crossed),
        "rules_sha256": evidence["rules_sha256"],
    }
    return [record], []


def _literal_rule(
    members: Sequence[Mapping[str, Any]],
    findings: Sequence[Finding],
    flow_claims: Sequence[Finding],
) -> Verdict:
    """G2: the command is a string literal by this project's proof and by Bandit's rating."""
    proofs = [member["blocker_proof"] for member in members if member.get("blocker_proof")]
    if not proofs or flow_claims:
        return None, []
    rated = [finding for finding in findings if _bandit_literal(finding) is not None]
    if not rated or not all(_bandit_literal(finding) for finding in rated):
        return None, [LITERAL_WITHOUT_SECOND_SOURCE]
    return [
        {"rule": LITERAL_COMMAND, "tool": "security-triage", **proofs[0]},
        {
            "rule": LITERAL_COMMAND,
            "tool": "bandit",
            "kind": "literal_command_rating",
            "raw_ids": sorted(finding["raw_id"] for finding in rated),
            "issue_severity": "LOW",
        },
    ], []


def _constant_rule(
    units: Sequence[Mapping[str, Any]],
    flow_claims: Sequence[Finding],
    evidence: Mapping[str, Any] | None,
) -> Verdict:
    """G4: Semgrep proves the shell command string of the call a compile-time constant."""
    calls = [(unit["path"], unit["sink_span"]) for unit in units if unit.get("sink_span")]
    if evidence is None or not calls:
        return None, []
    if any(unit.get("sink_kind") not in _SHELL_STRING_SINKS for unit in units):
        return None, []
    # The call's arguments could not be split with certainty: no proof about its command.
    if any(unit.get("arguments_unknown") for unit in units):
        return None, []
    if evidence["status"] != "completed":
        return None, [EVIDENCE_STEP_FAILED]
    constant: set[Location] = evidence["locations"]
    proven = [
        (
            path,
            (span["startLine"], span["startColumn"], span["endLine"], span["endColumn"]),
        )
        in constant
        for path, span in calls
    ]
    # The evidence must be about exactly this call, not about a call around or inside it.
    if not all(proven):
        return None, []
    if flow_claims:
        return None, [INDEPENDENT_FLOW_CLAIM]
    path, span = calls[0]
    return [
        {
            "rule": JS_CONSTANT_COMMAND,
            "tool": evidence["tool"],
            "tool_version": evidence["tool_version"],
            "kind": "command_is_a_compile_time_constant",
            "evidence_rule": evidence["evidence_rule"],
            "call": {"path": path, **span},
            "rules_sha256": evidence["rules_sha256"],
        }
    ], []


def construction_evidence_index(
    findings: Sequence[Finding],
    *,
    control_rule: str,
    evidence_rule: str,
) -> dict[str, set[Location]]:
    """Call locations the construction pack's control query and its evidence query report."""
    return codeql_evidence_index(findings, baseline_rule=control_rule, evidence_rule=evidence_rule)


def _construction_rule(
    units: Sequence[Mapping[str, Any]],
    flow_claims: Sequence[Finding],
    unresolved_claims: Sequence[Finding],
    evidence: Mapping[str, Any] | None,
) -> Verdict:
    """G5: CodeQL proves the shell command of the call built from constants and numbers only.

    Without the evidence configured this rule returns nothing, so older profiles decide exactly
    as before. With it, every reason a candidate is not filtered is recorded. A proof is applied
    only against alerts known to match a pattern (claim family `audit`): an alert that claims a
    data flow contradicts it, and one whose claim is not known leaves the conflict open.
    """
    calls = [(unit["path"], unit["sink_span"]) for unit in units if unit.get("sink_span")]
    if evidence is None or not calls:
        return None, []
    if any(unit.get("sink_kind") not in _SHELL_STRING_SINKS for unit in units):
        return None, []
    if any(unit.get("arguments_unknown") for unit in units):
        return None, []
    if evidence["status"] != "completed":
        return None, [EVIDENCE_STEP_FAILED]
    locations = [
        (path, (span["startLine"], span["startColumn"], span["endLine"], span["endColumn"]))
        for path, span in calls
    ]
    # The proof must be about exactly the located call: the control query must have examined
    # that span, and the evidence query must report that same span.
    if not all(location in evidence["locations"]["baseline"] for location in locations):
        return None, [CALL_NOT_EXAMINED]
    if not all(location in evidence["locations"]["evidence"] for location in locations):
        return None, [COMMAND_NOT_PROVEN]
    if flow_claims:
        return None, [PROOF_CONTRADICTED]
    if unresolved_claims:
        return None, [CLAIM_UNRESOLVED]
    path, span = calls[0]
    return [
        {
            "rule": JS_CONSTANT_OR_NUMERIC_COMMAND,
            "tool": evidence["tool"],
            "tool_version": evidence["tool_version"],
            "kind": "command_built_from_constants_and_numbers",
            "control_rule": evidence["control_rule"],
            "evidence_rule": evidence["evidence_rule"],
            "call": {"path": path, **span},
            "query_sha256": dict(evidence["query_sha256"]),
        }
    ], []


def _decide(
    units: Sequence[Mapping[str, Any]],
    members: Sequence[Mapping[str, Any]],
    findings: Sequence[Finding],
    *,
    complete: bool,
    codeql_evidence: Mapping[str, Any] | None,
    semgrep_evidence: Mapping[str, Any] | None,
    constant_evidence: Mapping[str, Any] | None,
    construction_evidence: Mapping[str, Any] | None = None,
    unanalysed_files: frozenset[str] | None = None,
) -> dict[str, Any]:
    """One candidate's decision. Every rule is checked; any satisfied rule filters."""
    claims = {
        record["raw_id"]: record for member in members for record in member["finding_evidence"]
    }
    if not complete:
        if unanalysed_files is None:
            return _kept([RUN_INCOMPLETE])
        return _partial_decision(units, members, findings, claims, unanalysed_files)
    codeql = [finding for finding in findings if finding["tool"] == "codeql"]
    flow_claims = [
        finding
        for finding in findings
        if finding["tool"] == "codeql"
        or claims.get(finding["raw_id"], {}).get("claim_family") == "flow"
    ]
    other_flow = [finding["raw_id"] for finding in flow_claims if finding["tool"] != "codeql"]
    calls = [(unit["path"], unit["sink_span"]) for unit in units if unit.get("sink_span")]

    codeql_verdict = _codeql_rule(codeql, other_flow, codeql_evidence)
    verdicts = [
        _semgrep_rule(calls, flow_claims, semgrep_evidence, codeql_verdict[1]),
        codeql_verdict,
        _literal_rule(members, findings, flow_claims),
        _constant_rule(units, flow_claims, constant_evidence),
        _construction_rule(
            units,
            flow_claims,
            [
                finding
                for finding in findings
                if finding["tool"] != "codeql"
                and claims.get(finding["raw_id"], {}).get("claim_family") not in ("flow", "audit")
            ],
            construction_evidence,
        ),
    ]
    evidence = [record for records, _ in verdicts if records for record in records]
    rules = list(dict.fromkeys(record["rule"] for record in evidence))
    if rules:
        return {
            "status": "filtered",
            "rule": rules[0],
            "rules": rules,
            "kept_because": [],
            "evidence": evidence,
        }
    kept = list(dict.fromkeys(code for _, codes in verdicts for code in codes))
    return {
        "status": "kept",
        "rule": None,
        "rules": [],
        "kept_because": kept or [NO_EVIDENCE],
        "evidence": [],
    }


def _kept(codes: list[str]) -> dict[str, Any]:
    return {"status": "kept", "rule": None, "rules": [], "kept_because": codes, "evidence": []}


def _partial_decision(
    units: Sequence[Mapping[str, Any]],
    members: Sequence[Mapping[str, Any]],
    findings: Sequence[Finding],
    claims: Mapping[str, Mapping[str, Any]],
    unanalysed_files: frozenset[str],
) -> dict[str, Any]:
    """A partial run scoped per candidate: only G2, and only where every tool read the file."""
    paths = {normalized_path(unit["path"]) for unit in units}
    if paths & {normalized_path(path) for path in unanalysed_files}:
        return _kept([FILE_NOT_ANALYSED])
    flow_claims = [
        finding
        for finding in findings
        if finding["tool"] == "codeql"
        or claims.get(finding["raw_id"], {}).get("claim_family") == "flow"
    ]
    records, codes = _literal_rule(members, findings, flow_claims)
    if not records:
        return _kept(list(dict.fromkeys([RUN_INCOMPLETE, *codes])))
    scope = {
        "rule": LITERAL_COMMAND,
        "tool": "security-triage",
        "kind": "partial_run_scope",
        "unanalysed_files": sorted(unanalysed_files),
    }
    return {
        "status": "filtered",
        "rule": LITERAL_COMMAND,
        "rules": [LITERAL_COMMAND],
        "kept_because": [],
        "evidence": [*records, scope],
        "partial_run": True,
    }


def _call_key(unit: Mapping[str, Any]) -> tuple[str, str, tuple[int, int, int, int]] | None:
    span, path, kind = unit.get("sink_span"), unit.get("path"), unit.get("sink_kind")
    if span is None or path is None or kind is None:
        return None
    return path, kind, (span["startLine"], span["startColumn"], span["endLine"], span["endColumn"])


def _g1_reason(finding: Finding, evidence: Mapping[str, Any] | None) -> tuple[str, str | None]:
    """G1 for one CodeQL flow alert: refuted when the evidence query no longer reports it."""
    if evidence is None:
        return REASON_OPEN, NO_EVIDENCE
    if evidence["status"] != "completed":
        return REASON_NOT_CHECKED, EVIDENCE_STEP_FAILED
    if finding.get("rule_id") not in set(evidence["baseline_rules"]):
        return REASON_OPEN, FLOW_WITHOUT_EVIDENCE_QUERY
    location = _location(finding)
    if location not in evidence["locations"]["baseline"]:
        return REASON_OPEN, EVIDENCE_QUERY_MISMATCH
    if location in evidence["locations"]["evidence"]:
        return REASON_OPEN, FLOW_STILL_REPORTED
    return REASON_REFUTED, None


def _g3_state(calls: Sequence[tuple[str, Span]], evidence: Mapping[str, Any] | None) -> str | None:
    """'applies' when Semgrep's control rule reports the call and its evidence rule does not."""
    if evidence is None or not calls:
        return None
    if evidence["status"] != "completed":
        return EVIDENCE_STEP_FAILED
    locations = evidence["locations"]

    def at_call(found: set[Location]) -> bool:
        return any(
            path == call_path
            and contains(span, {"startLine": a, "startColumn": b, "endLine": c, "endColumn": d})
            for path, (a, b, c, d) in found
            for call_path, span in calls
        )

    if not at_call(locations["baseline"]) or at_call(locations["evidence"]):
        return None
    return "applies"


def _g3_reason(claim: Finding, dead: set[DeadLines]) -> tuple[str, str | None]:
    """G3 for one flow alert: refuted when every reported path crosses a dead assignment."""
    traces = _trace_lines(claim)
    if not traces:
        return REASON_OPEN, FLOW_WITHOUT_TRACE
    for steps in traces:
        if not any(
            path == dead_path and first <= line <= last
            for path, line in steps
            for dead_path, first, last in dead
        ):
            return REASON_OPEN, FLOW_NOT_THROUGH_DEAD_CODE
    return REASON_REFUTED, None


def _alert_at_the_call(finding: Mapping[str, Any], keys: set[Any]) -> bool:
    """Whether the alert's own region is exactly the corners of the one proven call."""
    region = finding.get("reported_region")
    if not isinstance(region, Mapping) or len(keys) != 1:
        return False
    corners = next(iter(keys))[2]
    return (
        region.get("startLine"),
        region.get("startColumn"),
        region.get("endLine"),
        region.get("endColumn"),
    ) == tuple(corners)


def _decide_per_reason(
    units: Sequence[Mapping[str, Any]],
    members: Sequence[Mapping[str, Any]],
    findings: Sequence[Finding],
    *,
    complete: bool,
    unanalysed_files: frozenset[str] | None,
    codeql_evidence: Mapping[str, Any] | None,
    semgrep_evidence: Mapping[str, Any] | None,
    argv_evidence: Mapping[str, Any] | None,
    argv_proofs: Mapping[tuple[str, str, tuple[int, int, int, int]], Mapping[str, Any]] | None,
    origin_evidence: Mapping[str, Any] | None = None,
    origin_proofs: Mapping[tuple[str, str, tuple[int, int, int, int]], Mapping[str, Any]]
    | None = None,
) -> dict[str, Any]:
    """One candidate's ledger: a status per alert; filtered only when every alert is refuted."""
    claims = {
        record["raw_id"]: record for member in members for record in member["finding_evidence"]
    }
    role_of = {
        raw_id: unit.get("argument_role") for unit in units for raw_id in unit["raw_finding_ids"]
    }
    calls = [(unit["path"], unit["sink_span"]) for unit in units if unit.get("sink_span")]
    partial = not complete
    scope_missing: str | None = None
    if partial:
        paths = {normalized_path(unit["path"]) for unit in units if unit.get("path")}
        if unanalysed_files is None:
            scope_missing = RUN_INCOMPLETE
        elif not paths or paths & {normalized_path(p) for p in unanalysed_files}:
            scope_missing = FILE_NOT_ANALYSED

    # Local proofs that the command is constant (they need no complete run).
    proofs = [member["blocker_proof"] for member in members if member.get("blocker_proof")]
    rated = [finding for finding in findings if _bandit_literal(finding) is not None]
    literal = bool(proofs) and bool(rated) and all(_bandit_literal(f) for f in rated)
    literal_code = LITERAL_WITHOUT_SECOND_SOURCE if proofs and not literal else None
    keys = {key for unit in units if (key := _call_key(unit)) is not None}
    argv_proof = None
    examined: dict[str, Any] = {}
    if len(keys) == 1 and argv_proofs is not None:
        found = argv_proofs.get(next(iter(keys)))
        argv_proof = found if found is not None and found.get("id") else None
        # What the project's proof found at this call, so a kept candidate says why G8 did not act.
        examined["constant_argv"] = (
            "proven" if argv_proof is not None else (found or {}).get("not_proven")
        )
    argv_ok, argv_code, argv_status = False, None, REASON_OPEN
    if argv_proof is not None and argv_evidence is not None:
        if argv_evidence["status"] != "completed":
            argv_code, argv_status = EVIDENCE_STEP_FAILED, REASON_NOT_CHECKED
        else:
            path = next(iter(keys))[0]
            argv_ok, _ = semgrep_confirms(argv_proof, path, argv_evidence["locations"])
            argv_code = None if argv_ok else ARGV_NOT_CONFIRMED
    # Rule G9: the project's constant-origin proof counts only with the second source's own
    # confirmation of the same call (path, first line, sink kind).
    origin_proof = None
    if len(keys) == 1 and origin_proofs is not None:
        found = origin_proofs.get(next(iter(keys)))
        origin_proof = found if found is not None and found.get("id") else None
        examined["constant_origin"] = (
            "proven" if origin_proof is not None else (found or {}).get("not_proven")
        )
    origin_ok, origin_code, origin_status = False, None, REASON_OPEN
    if origin_proof is not None and origin_evidence is not None:
        if origin_evidence["status"] != "completed":
            origin_code, origin_status = EVIDENCE_STEP_FAILED, REASON_NOT_CHECKED
        else:
            path, kind, corners = next(iter(keys))
            origin_ok = (normalized_path(path), corners[0], kind) in origin_evidence["confirmed"]
            origin_code = None if origin_ok else ORIGIN_NOT_CONFIRMED
    constant = literal or argv_ok or origin_ok

    g3 = None if partial else _g3_state(calls, semgrep_evidence)
    dead: set[DeadLines] = (
        semgrep_evidence["locations"]["dead"]
        if g3 == "applies" and semgrep_evidence is not None
        else set()
    )
    reasons: list[dict[str, Any]] = []
    for finding in findings:
        claim = claims.get(finding["raw_id"], {})
        family = "flow" if finding["tool"] == "codeql" else claim.get("claim_family")
        rule_id = str(finding.get("rule_id") or "")
        if finding["tool"] == "semgrep":
            # Semgrep prefixes a rule ID with the path of its staged file.
            rule_id = rule_id.rsplit(".", 1)[-1]
        status: str = REASON_OPEN
        code: str | None = NO_EVIDENCE
        by: str | None = None
        if scope_missing is not None:
            status, code = REASON_NOT_CHECKED, scope_missing
        elif family == "flow":
            if partial:
                # G1 and G3 compare whole-run evidence; a partial run leaves them unchecked.
                status, code = REASON_NOT_CHECKED, RUN_INCOMPLETE
            else:
                if finding["tool"] == "codeql" and codeql_evidence is not None:
                    status, code = _g1_reason(finding, codeql_evidence)
                    by = CODEQL_SAFETY_EVIDENCE if status == REASON_REFUTED else None
                blocked = finding["tool"] == "codeql" and code in {
                    FLOW_STILL_REPORTED,
                    EVIDENCE_STEP_FAILED,
                }
                if status != REASON_REFUTED and g3 == "applies" and not blocked:
                    dead_status, dead_code = _g3_reason(finding, dead)
                    if dead_status == REASON_REFUTED:
                        status, code, by = REASON_REFUTED, None, SEMGREP_DEAD_BRANCH
                    elif code == NO_EVIDENCE:
                        code = dead_code
                elif status == REASON_OPEN and code == NO_EVIDENCE and g3 == EVIDENCE_STEP_FAILED:
                    status, code = REASON_NOT_CHECKED, EVIDENCE_STEP_FAILED
            if status not in _REFUTED_STATUSES and status != REASON_NOT_CHECKED and constant:
                status, code = REASON_CONTRADICTED, CONSTANT_PROOF_CONTRADICTED
        elif family == "audit":
            if constant and rule_id == _WILDCARD_TEST:
                status, code = REASON_OPEN, WILDCARD_NOT_REFUTED
            elif argv_ok and not _alert_at_the_call(finding, keys):
                status, code = REASON_OPEN, ALERT_NOT_AT_PROVEN_CALL
            elif argv_ok:
                by, code = CONSTANT_ARGV, None
                status = REASON_REFUTED
                if rule_id == _PARTIAL_PATH_TEST:
                    if argv_proof is not None and argv_proof.get("program_literal"):
                        status = REASON_REFUTED_UNDER_ASSUMPTION
                    else:
                        status, code, by = REASON_OPEN, NO_EVIDENCE, None
            elif literal:
                by, code = LITERAL_COMMAND, None
                status = (
                    REASON_REFUTED_UNDER_ASSUMPTION
                    if rule_id == _PARTIAL_PATH_TEST
                    else REASON_REFUTED
                )
            elif origin_ok:
                by, code = CONSTANT_ORIGIN, None
                status = (
                    REASON_REFUTED_UNDER_ASSUMPTION
                    if rule_id == _PARTIAL_PATH_TEST
                    else REASON_REFUTED
                )
            elif argv_code is not None:
                status, code = argv_status, argv_code
            elif origin_code is not None:
                status, code = origin_status, origin_code
            elif literal_code is not None:
                code = literal_code
        else:
            code = CLAIM_NOT_CLASSIFIED
        reasons.append(
            {
                "raw_id": finding["raw_id"],
                "tool": finding["tool"],
                "rule_id": rule_id,
                "claim_family": family,
                "argument_role": role_of.get(finding["raw_id"]),
                "status": status,
                "refuted_by": by,
                "kept_because": None if status in _REFUTED_STATUSES else code,
            }
        )

    if not all(reason["status"] in _REFUTED_STATUSES for reason in reasons):
        kept = list(
            dict.fromkeys(r["kept_because"] for r in reasons if r["kept_because"] is not None)
        )
        return {
            "status": "kept",
            "rule": None,
            "rules": [],
            "kept_because": kept or [NO_EVIDENCE],
            "evidence": [],
            "reasons": reasons,
            "examined": examined,
        }
    order = [
        SEMGREP_DEAD_BRANCH,
        CODEQL_SAFETY_EVIDENCE,
        LITERAL_COMMAND,
        CONSTANT_ARGV,
        CONSTANT_ORIGIN,
    ]
    used = {reason["refuted_by"] for reason in reasons}
    rules = [rule for rule in order if rule in used]
    evidence: list[dict[str, Any]] = []
    if SEMGREP_DEAD_BRANCH in used and semgrep_evidence is not None:
        evidence.append(
            {
                "rule": SEMGREP_DEAD_BRANCH,
                "tool": semgrep_evidence["tool"],
                "tool_version": semgrep_evidence["tool_version"],
                "kind": "request_flow_only_through_a_branch_that_never_runs",
                "dead_lines": sorted(
                    [path, first, last]
                    for path, first, last in dead
                    if any(path == p for p, _ in calls)
                ),
                "refuted_raw_ids": sorted(
                    r["raw_id"] for r in reasons if r["refuted_by"] == SEMGREP_DEAD_BRANCH
                ),
                "rules_sha256": semgrep_evidence["rules_sha256"],
            }
        )
    if CODEQL_SAFETY_EVIDENCE in used and codeql_evidence is not None:
        evidence.append(
            {
                "rule": CODEQL_SAFETY_EVIDENCE,
                "tool": codeql_evidence["tool"],
                "tool_version": codeql_evidence["tool_version"],
                "kind": "safety_evidence_query_removed_every_flow",
                "evidence_rule": codeql_evidence["evidence_rule"],
                "refuted_raw_ids": sorted(
                    r["raw_id"] for r in reasons if r["refuted_by"] == CODEQL_SAFETY_EVIDENCE
                ),
                "query_sha256": dict(codeql_evidence["query_sha256"]),
            }
        )
    if LITERAL_COMMAND in used:
        evidence += [
            {"rule": LITERAL_COMMAND, "tool": "security-triage", **proofs[0]},
            {
                "rule": LITERAL_COMMAND,
                "tool": "bandit",
                "kind": "literal_command_rating",
                "raw_ids": sorted(finding["raw_id"] for finding in rated),
                "issue_severity": "LOW",
            },
        ]
    if CONSTANT_ARGV in used and argv_proof is not None and argv_evidence is not None:
        evidence += [
            {"rule": CONSTANT_ARGV, "tool": "security-triage", **argv_proof},
            {
                "rule": CONSTANT_ARGV,
                "tool": argv_evidence["tool"],
                "tool_version": argv_evidence["tool_version"],
                "kind": "every_argv_element_reported_constant",
                "element_rule": argv_evidence["element_rule"],
                "constant_rule": argv_evidence["constant_rule"],
                "elements": [element["span"] for element in argv_proof["elements"]],
                "rules_sha256": argv_evidence["rules_sha256"],
            },
        ]
    if CONSTANT_ORIGIN in used and origin_proof is not None and origin_evidence is not None:
        evidence += [
            {"rule": CONSTANT_ORIGIN, "tool": "security-triage", **origin_proof},
            {
                "rule": CONSTANT_ORIGIN,
                "tool": origin_evidence["tool"],
                "tool_version": origin_evidence["tool_version"],
                "kind": "second_engine_confirms_the_command_is_constant",
                "script_sha256": origin_evidence["script_sha256"],
            },
        ]
    decision: dict[str, Any] = {
        "status": "filtered",
        "rule": rules[0],
        "rules": rules,
        "kept_because": [],
        "evidence": evidence,
        "reasons": reasons,
        "examined": examined,
    }
    if any(r["status"] == REASON_REFUTED_UNDER_ASSUMPTION for r in reasons):
        decision["assumptions"] = ["A1"]
    if partial:
        decision["partial_run"] = True
        evidence.append(
            {
                "rule": rules[0],
                "tool": "security-triage",
                "kind": "partial_run_scope",
                "unanalysed_files": sorted(unanalysed_files or ()),
            }
        )
    return decision


def adjudicate(
    units: Sequence[Mapping[str, Any]],
    assessments: Sequence[Mapping[str, Any]],
    findings: Sequence[Finding],
    *,
    complete: bool,
    codeql_evidence: Mapping[str, Any] | None = None,
    semgrep_evidence: Mapping[str, Any] | None = None,
    constant_evidence: Mapping[str, Any] | None = None,
    construction_evidence: Mapping[str, Any] | None = None,
    per_candidate: bool = False,
    unanalysed_files: frozenset[str] | None = None,
    per_reason: bool = False,
    argv_evidence: Mapping[str, Any] | None = None,
    argv_proofs: Mapping[tuple[str, str, tuple[int, int, int, int]], Mapping[str, Any]]
    | None = None,
    origin_evidence: Mapping[str, Any] | None = None,
    origin_proofs: Mapping[tuple[str, str, tuple[int, int, int, int]], Mapping[str, Any]]
    | None = None,
) -> list[dict[str, Any]]:
    """Return the assessments with their candidate, disposition and adjudication record.

    `codeql_evidence` describes a run of CodeQL's safety-evidence queries: {tool, tool_version,
    status, baseline_rules, evidence_rule, query_sha256, locations}, with locations from
    `codeql_evidence_index`. `semgrep_evidence` describes a run of Semgrep's dead-branch rules:
    {tool, tool_version, status, baseline_rule, evidence_rule, dead_code_rule, rules_sha256,
    locations}, with locations from `semgrep_evidence_index`. `constant_evidence` describes a
    run of Semgrep's constant-command rule: {tool, tool_version, status, evidence_rule,
    rules_sha256, locations}, with locations from `constant_evidence_index`.
    `construction_evidence` describes a run of CodeQL's construction-evidence pack for
    JavaScript: {tool, tool_version, status, control_rule, evidence_rule, query_sha256,
    locations}, with locations from `construction_evidence_index`. `complete` is False when any
    scanner of the run was partial or failed; nothing is filtered then, unless `per_candidate` is
    set and `unanalysed_files` names every file a tool or the sink locator did not analyse: then G2
    may act on candidates outside those files (module docstring). `unanalysed_files` is None when
    the list is unknown, which keeps everything.

    `per_reason` selects the ledger of `_decide_per_reason` (module docstring). Then
    `argv_proofs` maps (path, sink kind, call corners) to `argv_proof.constant_argv_proofs`
    output and `argv_evidence` describes Semgrep's argv element rules: {tool, tool_version,
    status, element_rule, constant_rule, rules_sha256, locations}, with locations from
    `argv_proof.argv_evidence_index`. G4 and G5 take no part in that mode.

    In that mode `origin_proofs` turns on rule G9: it maps the same keys to
    `const_origin.constant_origin_proofs` output, and `origin_evidence` describes the second
    source's run: {tool, tool_version, status, script_sha256, confirmed}, with `confirmed` the
    set of (normalized path, first line of the call, sink kind) it confirmed on its own. A proof
    without a completed, agreeing second source filters nothing.
    """
    if per_reason and origin_proofs is not None:
        version = ORIGIN_ADJUDICATION_VERSION
    elif per_reason:
        version = PER_REASON_ADJUDICATION_VERSION
    elif per_candidate:
        version = PER_CANDIDATE_ADJUDICATION_VERSION
    elif construction_evidence is not None:
        version = CONSTRUCTION_ADJUDICATION_VERSION
    else:
        version = ADJUDICATION_VERSION
    by_unit = {assessment["unit_id"]: assessment for assessment in assessments}
    by_raw_id = {finding["raw_id"]: finding for finding in findings}
    groups: dict[str, list[Mapping[str, Any]]] = {}
    basis: dict[str, str] = {}
    for unit in units:
        key, how = candidate_identity(unit)
        groups.setdefault(key, []).append(unit)
        basis[key] = how

    result: dict[str, dict[str, Any]] = {}
    for key, members in groups.items():
        member_assessments = [by_unit[unit["unit_id"]] for unit in members]
        member_findings = [
            by_raw_id[raw_id] for unit in members for raw_id in unit["raw_finding_ids"]
        ]
        if per_reason:
            decision = _decide_per_reason(
                members,
                member_assessments,
                member_findings,
                complete=complete,
                unanalysed_files=unanalysed_files if per_candidate else None,
                codeql_evidence=codeql_evidence,
                semgrep_evidence=semgrep_evidence,
                argv_evidence=argv_evidence,
                argv_proofs=argv_proofs,
                origin_evidence=origin_evidence,
                origin_proofs=origin_proofs,
            )
        else:
            decision = _decide(
                members,
                member_assessments,
                member_findings,
                complete=complete,
                codeql_evidence=codeql_evidence,
                semgrep_evidence=semgrep_evidence,
                constant_evidence=constant_evidence,
                construction_evidence=construction_evidence,
                unanalysed_files=unanalysed_files if per_candidate else None,
            )
        if decision["rules"]:
            reason = " ".join(
                _REASONS[rule].format(
                    evidence_rule=(
                        (construction_evidence or {})
                        if rule == JS_CONSTANT_OR_NUMERIC_COMMAND
                        else (codeql_evidence or {})
                    ).get("evidence_rule", "")
                )
                for rule in decision["rules"][:1]
            )
            if len(decision["rules"]) > 1:
                reason += " Quy tắc khác cũng thỏa: " + ", ".join(decision["rules"][1:]) + "."
            if decision.get("partial_run"):
                reason += _PARTIAL_SCOPE_NOTE
        else:
            reason = " ".join(_KEPT[code] for code in decision["kept_because"])
        candidate = {
            "key": key,
            "basis": basis[key],
            "unit_ids": sorted(unit["unit_id"] for unit in members),
            "tools": sorted({finding["tool"] for finding in member_findings}),
            "priority": min(
                (assessment["priority"] for assessment in member_assessments),
                key=_TIER_ORDER.__getitem__,
            ),
        }
        for assessment in member_assessments:
            result[assessment["unit_id"]] = {
                **assessment,
                "candidate": candidate,
                "disposition": FILTERED if decision["rules"] else REVIEW,
                "adjudication": {**decision, "version": version, "reason": reason},
            }
    return [result[assessment["unit_id"]] for assessment in assessments]
