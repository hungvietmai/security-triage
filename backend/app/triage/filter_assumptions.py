"""Typed assumptions and the three-way state of a filtered unit, read from its stored record.

filter-assumptions-v1. Pure and read-only: it takes a stored adjudication record (as `adjudicate`,
the CWE-22 ledgers, rule G6 and rule G10 write it) and returns a new view. It never changes the
record, a decision, a disposition or any stored byte, and nothing calls it while a scan runs.

For a unit the evidence filtered it states, in one shape for the five families:

- the **rules** and pointers to the **evidence** they used;
- the **scope of the weakness** each rule assessed, and what it did not assess;
- the **assumptions** the conclusion needs, each typed (`VOCABULARY`), with the word of the
  command or the stored field it comes from;
- the **gaps**: what the stored evidence does not contain although it decides the conclusion;
- the **validity scope** of the evidence: the call, the file or the analysed program; this run;
  a partial run; what a proof accepted without recording (`cwd=`, `stdin=`, `input=`);
- the **state**: `safe_on_evidence` (no assumption, no gap), `conditional` (assumptions only),
  or `not_enough_evidence` (a gap). Not enough evidence does not mean unsafe.

The state is decided by these rules alone, in this order: a unit that is not filtered has no
state; a rule this version does not model gives no state (`modelled: false`); any gap gives
`not_enough_evidence`; any assumption gives `conditional`; otherwise `safe_on_evidence`.

Assumptions come only from a stored field or from a cited rule constant, never from a repository,
a file name or a known case. The command forms of rules G2 and G8 are classified by
`exec_forms` (exec-forms-v1). The decision-level marker `assumptions: ["A1"]` that per-reason
adjudication writes when Bandit's B607 was answered under assumption A1 is reported as
`recorded_marker` and not used: it follows Bandit's report, not the proof.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence
from typing import Any, Final

from app.triage import exec_forms as ef
from app.triage.adjudicate import (
    CODEQL_SAFETY_EVIDENCE,
    CONSTANT_ARGV,
    CONSTANT_ORIGIN,
    JS_CONSTANT_COMMAND,
    JS_CONSTANT_OR_NUMERIC_COMMAND,
    LITERAL_COMMAND,
    SEMGREP_DEAD_BRANCH,
)
from app.triage.path_evidence_ledger import ASSUMPTIONS as G6_ASSUMPTIONS
from app.triage.path_evidence_ledger import G6_RULE

VERSION: Final = "filter-assumptions-v1"
FORMS_VERSION: Final = ef.FORMS_VERSION
G10_RULE: Final = "G10_SQL_TEXT_NOT_DATA"

SAFE_ON_EVIDENCE: Final = "safe_on_evidence"
CONDITIONAL: Final = "conditional"
NOT_ENOUGH_EVIDENCE: Final = "not_enough_evidence"
STATES: Final = (SAFE_ON_EVIDENCE, CONDITIONAL, NOT_ENOUGH_EVIDENCE)

# The command forms' vocabulary (exec_forms), and the vocabulary of the other rules.
PROGRAM_SEARCH_PATH: Final = ef.PROGRAM_SEARCH_PATH
INTERPRETER_PATH: Final = ef.INTERPRETER_PATH
MODULE_SEARCH_PATH: Final = ef.MODULE_SEARCH_PATH
EXECUTED_FILE: Final = ef.EXECUTED_FILE
PACKAGE_SOURCE: Final = ef.PACKAGE_SOURCE
ENVIRONMENT: Final = ef.ENVIRONMENT
SHELL_RUNTIME: Final = ef.SHELL_RUNTIME
WORKING_DIRECTORY: Final = "working_directory_trusted"
LIBRARY_MODEL: Final = "library_model"
DECLARED_BY_RULE: Final = "declared_by_rule"
FILE_LOCAL_BINDINGS: Final = "file_local_bindings"
ANALYSED_FILES_ONLY: Final = "analysed_files_only"
PARTIAL_RUN: Final = "partial_run"
INDIRECT_CONFIGURED_TASK: Final = ef.INDIRECT_CONFIGURED_TASK
TARGET_RELATIVE_TO_WORKING_DIRECTORY: Final = ef.TARGET_RELATIVE_TO_WORKING_DIRECTORY
PROGRAM_FROM_STDIN: Final = ef.PROGRAM_FROM_STDIN
INLINE_CODE_RUNS_COMMANDS: Final = ef.INLINE_CODE_RUNS_COMMANDS
SHELL_EXPANSION: Final = ef.SHELL_EXPANSION
SHELL_TEXT_NOT_CLASSIFIED: Final = ef.SHELL_TEXT_NOT_CLASSIFIED
COMMAND_NOT_CLASSIFIED: Final = ef.COMMAND_NOT_CLASSIFIED
PROGRAM_NOT_IN_TABLE: Final = ef.PROGRAM_NOT_IN_TABLE
COMMAND_NOT_RECORDED: Final = "command_not_recorded"
PROOF_NOT_STORED: Final = "proof_not_stored"
PROOF_NOT_READABLE: Final = "proof_not_readable"


def _entry(kind: str, category: str, statement: str, produced_by: str) -> dict[str, str]:
    return {
        "kind": kind,
        "category": category,
        "statement": statement,
        "produced_by": produced_by,
    }


# kind: assumption (makes a unit conditional), gap (not enough evidence), validity (scope only).
# category: runtime (the execution environment), model (a model the rule declares), evidence
# (the evidence itself).
VOCABULARY: Final[dict[str, dict[str, str]]] = {
    PROGRAM_SEARCH_PATH: _entry(
        "assumption",
        "runtime",
        "Chương trình được gọi bằng tên không có đường dẫn nên được tìm qua PATH (trên Windows, "
        "thư mục hiện tại được tìm trước); PATH được tin.",
        "G2, G8: tên chương trình trong chứng minh",
    ),
    INTERPRETER_PATH: _entry(
        "assumption",
        "runtime",
        "Trình thông dịch là sys.executable của tiến trình đang chạy; vị trí và bản cài của nó "
        "được tin.",
        "G8: phần tử kind sys.executable",
    ),
    MODULE_SEARCH_PATH: _entry(
        "assumption",
        "runtime",
        "Mô-đun được tìm qua đường tìm mô-đun (với python -m: thư mục làm việc, PYTHONPATH, "
        "site-packages; -r của node, ruby; import trong mã viết sẵn); đường tìm này được tin.",
        "G2, G8: -m, -r, import trong -c",
    ),
    EXECUTED_FILE: _entry(
        "assumption",
        "runtime",
        "Lệnh chạy nội dung một tệp có đường dẫn tuyệt đối (script đưa cho trình thông dịch, tệp "
        "được source); nội dung tệp được tin.",
        "G2, G8: đối số script tuyệt đối",
    ),
    PACKAGE_SOURCE: _entry(
        "assumption",
        "runtime",
        "Lệnh cài hay chạy một gói theo tên từ kho gói đã cấu hình; kho và gói được tin (chuỗi "
        "cung ứng, ngoài phạm vi CWE-78).",
        "G2, G8: pip/apt/brew... install theo tên",
    ),
    ENVIRONMENT: _entry(
        "assumption",
        "runtime",
        "Giá trị lấy từ biến môi trường (mở rộng $VAR hay ~ trong văn bản shell; biến do người vận "
        "hành đặt) được tin.",
        "G2, G8: $ ngoài nháy đơn; G6: A-OPERATOR",
    ),
    SHELL_RUNTIME: _entry(
        "assumption",
        "runtime",
        "Chỉ ở cách đọc chặt: shell chạy chuỗi lệnh do nền tảng chọn (/bin/sh trên POSIX, COMSPEC "
        "trên Windows) được tin.",
        "G2, chuỗi shell của G8 (cách đọc chặt)",
    ),
    WORKING_DIRECTORY: _entry(
        "assumption",
        "runtime",
        "Thư mục của máy chủ và thư mục làm việc của tiến trình (process.cwd()) do người vận hành "
        "chọn và được tin.",
        "G6: A-OPERATOR",
    ),
    LIBRARY_MODEL: _entry(
        "assumption",
        "model",
        "Thư viện hay framework hành xử như mô hình mà quy tắc khai báo (rào chắn và loại trừ sink "
        "của gói truy vấn; phiên bản thư viện đã đọc).",
        "G1: gói bằng chứng; G6: A-LIBRARY",
    ),
    DECLARED_BY_RULE: _entry(
        "assumption",
        "model",
        "Một giả định mà quy tắc khai báo trong bản ghi nhưng phiên bản suy ra này chưa có kiểu.",
        "G6: giả định declared chưa biết",
    ),
    FILE_LOCAL_BINDINGS: _entry(
        "assumption",
        "evidence",
        "Bằng chứng chỉ xét một tệp: tên được gán đúng một lần trong tệp không bị mã ở nơi khác "
        "gán lại (ví dụ module.NAME = ...).",
        "G9, G10: names khác rỗng",
    ),
    ANALYSED_FILES_ONLY: _entry(
        "assumption",
        "evidence",
        "Bằng chứng vượt ra ngoài tệp của lời gọi chỉ đúng cho các tệp mà mọi công cụ đã phân "
        "tích, trong khi lượt chạy dở.",
        "không quy tắc nào hiện nay (G1, G3, G6, G10 giữ mọi mục khi lượt chạy dở)",
    ),
    PARTIAL_RUN: _entry(
        "validity",
        "evidence",
        "Quyết định đến từ lượt chạy dở; quy tắc chỉ dùng bằng chứng nằm trong tệp của lời gọi, "
        "tệp mà mọi công cụ đã phân tích. Không tự làm mục thành có điều kiện.",
        "G2 (partial_run_scope), sổ lý do (partial_run)",
    ),
    INDIRECT_CONFIGURED_TASK: _entry(
        "gap",
        "evidence",
        "Lệnh hằng chuyển quyền chạy cho một tác vụ, script hay hook mà cấu hình dự án định nghĩa "
        "(package.json, Makefile, tox, build backend, bộ thu thập kiểm thử), tìm qua thư mục làm "
        "việc. Bằng chứng không đọc cấu hình đó nên không xác định được thứ được chạy.",
        "G2, G8: trình chạy tác vụ, công cụ build",
    ),
    TARGET_RELATIVE_TO_WORKING_DIRECTORY: _entry(
        "gap",
        "evidence",
        "Chương trình hay script được gọi bằng đường dẫn tương đối nên tệp được chạy do thư mục "
        "làm việc quyết định; bản ghi không chứa thư mục làm việc.",
        "G2, G8: đường dẫn tương đối",
    ),
    PROGRAM_FROM_STDIN: _entry(
        "gap",
        "evidence",
        "Trình thông dịch hay shell đọc chương trình từ đầu vào chuẩn (không có đối số chương "
        "trình, '-', '-s'), hoặc xargs đọc đối số từ đó; bằng chứng không xét đầu vào chuẩn.",
        "G2, G8: trình thông dịch không có chương trình",
    ),
    INLINE_CODE_RUNS_COMMANDS: _entry(
        "gap",
        "evidence",
        "Mã viết sẵn đưa cho trình thông dịch tự chạy tiến trình hay mã khác; phép phân loại "
        "không lần theo các lệnh đó.",
        "G2, G8: -c, -e có subprocess, system, exec",
    ),
    SHELL_EXPANSION: _entry(
        "gap",
        "evidence",
        "Văn bản shell có phần được tính lúc chạy (thay thế lệnh, mở rộng tên tệp), nên một phần "
        "lệnh không nằm trong văn bản.",
        "G2, G8: `...`, $(...), * hay ? ngoài nháy",
    ),
    SHELL_TEXT_NOT_CLASSIFIED: _entry(
        "gap",
        "evidence",
        "Không đọc được cấu trúc văn bản shell (vòng lặp, case, dấu nháy không đóng).",
        "G2, G8: văn bản shell",
    ),
    COMMAND_NOT_CLASSIFIED: _entry(
        "gap",
        "evidence",
        "Không phân loại được dạng lệnh (rỗng, hoặc lồng quá sâu).",
        "G2, G8",
    ),
    PROGRAM_NOT_IN_TABLE: _entry(
        "gap",
        "evidence",
        "Chương trình không có trong bảng nào của bộ phân loại, nên không biết nó làm gì với "
        "đối số của mình (chỉ ở cách đọc bảng đóng; cách đọc mặc định coi đó là chương trình "
        "chạy trực tiếp).",
        "G2, G8: chương trình ngoài bảng (programs=closed)",
    ),
    ef.MODULE_RUN_FROM_SEARCH_PATH: _entry(
        "gap",
        "evidence",
        "Trình thông dịch được bảo chạy một mô-đun theo tên (python -m): lệnh nêu tên mô-đun nhưng "
        "không chứa nó, và đường tìm mô-đun bắt đầu bằng thư mục làm việc, nên mã được chạy không "
        "do lệnh quyết định (chỉ ở cách đọc bảng đóng).",
        "G2, G8: -m (programs=closed)",
    ),
    COMMAND_NOT_RECORDED: _entry(
        "gap",
        "evidence",
        "Bản ghi đã lưu không chứa lệnh đã được chứng minh là hằng (const-origin-v1 chỉ lưu dạng "
        "và tên; G4, G5 chỉ lưu vị trí lời gọi), nên không xác định được dạng lệnh.",
        "G9, G4, G5",
    ),
    PROOF_NOT_STORED: _entry(
        "gap",
        "evidence",
        "Quyết định gạn nêu quy tắc nhưng bản ghi không có chứng minh của quy tắc đó.",
        "mọi quy tắc có chứng minh",
    ),
    PROOF_NOT_READABLE: _entry(
        "gap",
        "evidence",
        "Chứng minh đã lưu có phần mà phiên bản suy ra này không đọc được.",
        "G8: kind lạ hay văn bản phần tử không phải literal",
    ),
}

# Map a family name to its CWE, without importing the workflow layer.
FAMILY_CWE: Final = {
    "command-injection": "CWE-78",
    "path-traversal": "CWE-22",
    "path-traversal-js": "CWE-22",
    "sql-injection": "CWE-89",
    "cross-site-scripting": "CWE-79",
    "ssrf": "CWE-918",
}
_EXTENT_ORDER: Final = {"call": 0, "file": 1, "analysed_program": 2}
_NOT_ASSESSED_78: Final = (
    "cách chương trình được tìm (PATH, trình thông dịch: CWE-426, CWE-427)",
    "thư mục làm việc, đầu vào chuẩn và cấu hình thực thi",
    "tiêm đối số vào tùy chọn của chính chương trình (CWE-88)",
    "nội dung của chương trình được chạy",
)
# rule -> (CWE, extent of the evidence, what the rule assessed, what it did not)
_RULES: Final[dict[str, tuple[str, str, str, tuple[str, ...]]]] = {
    LITERAL_COMMAND: (
        "CWE-78",
        "call",
        "Dữ liệu có tới lệnh không: toàn bộ chuỗi lệnh shell là chuỗi hằng viết tại lời gọi.",
        _NOT_ASSESSED_78,
    ),
    CONSTANT_ARGV: (
        "CWE-78",
        "call",
        "Dữ liệu có tới lệnh không: mọi phần tử của danh sách đối số là chuỗi hằng hay "
        "sys.executable viết tại lời gọi.",
        _NOT_ASSESSED_78,
    ),
    CONSTANT_ORIGIN: (
        "CWE-78",
        "file",
        "Dữ liệu có tới lệnh không: lệnh chỉ gồm hằng, kể cả qua tên được gán đúng một lần trong "
        "hàm bao quanh hay ở mức mô-đun.",
        _NOT_ASSESSED_78,
    ),
    JS_CONSTANT_COMMAND: (
        "CWE-78",
        "file",
        "Chuỗi lệnh của exec/execSync là hằng lúc biên dịch.",
        _NOT_ASSESSED_78,
    ),
    JS_CONSTANT_OR_NUMERIC_COMMAND: (
        "CWE-78",
        "analysed_program",
        "Chuỗi lệnh của exec/execSync chỉ gồm hằng và giá trị số.",
        _NOT_ASSESSED_78,
    ),
    SEMGREP_DEAD_BRANCH: (
        "CWE-78",
        "file",
        "Dữ liệu request chỉ tới lệnh qua phép gán trong nhánh không bao giờ chạy.",
        (),
    ),
    CODEQL_SAFETY_EVIDENCE: (
        "",
        "analysed_program",
        "Mọi luồng CodeQL báo tới vị trí bị truy vấn có bằng chứng an toàn loại bỏ (rào chắn hay "
        "loại trừ sink đã chứng minh).",
        ("nguồn ngoài mô hình đe dọa của truy vấn",),
    ),
    G6_RULE: (
        "CWE-22",
        "analysed_program",
        "Toàn bộ đường dẫn ở vị trí do máy chủ chọn; mọi nguồn báo tới đó là tệp tải lên.",
        ("nội dung tệp tải lên",),
    ),
    G10_RULE: (
        "CWE-89",
        "file",
        "Không giá trị nào đưa vào văn bản SQL là dữ liệu: chỉ hằng, tên gán một lần cho hằng, "
        "số hay placeholder.",
        ("hành vi của lời gọi nhận văn bản", "SQL bậc hai"),
    ),
}
# G6's declared assumptions, by id, in this vocabulary.
_G6_DECLARED: Final = {
    "A-OPERATOR": (ENVIRONMENT, WORKING_DIRECTORY),
    "A-LIBRARY": (LIBRARY_MODEL,),
}


class _View:
    def __init__(self) -> None:
        self.assumptions: list[dict[str, Any]] = []
        self.gaps: list[dict[str, Any]] = []
        self.checked: list[dict[str, Any]] = []
        self.forms: list[str] = []

    def add(self, kind: str, rule: str, applies_to: str, derived_from: str) -> None:
        entry = VOCABULARY[kind]
        item = {
            "id": kind,
            "category": entry["category"],
            "statement": entry["statement"],
            "rule": rule,
            "applies_to": applies_to,
            "derived_from": derived_from,
        }
        target = self.gaps if entry["kind"] == "gap" else self.assumptions
        if item not in target:
            target.append(item)

    def take(self, forms: ef.FormResult, rule: str, derived_from: str) -> None:
        for name in forms["forms"]:
            if name not in self.forms:
                self.forms.append(name)
        for found in [*forms["assumptions"], *forms["gaps"]]:
            self.add(found["id"], rule, found["applies_to"], derived_from)


def _own_proof(
    evidence: Sequence[Mapping[str, Any]], rule: str, proof_id: str
) -> tuple[int, Mapping[str, Any]] | None:
    for index, item in enumerate(evidence):
        if item.get("rule") == rule and item.get("tool") == "security-triage":
            if item.get("id") == proof_id:
                return index, item
    return None


def _argv(elements: Sequence[Mapping[str, Any]]) -> list[ef.Word] | None:
    words: list[ef.Word] = []
    for element in elements:
        kind = element.get("kind")
        if kind == "sys.executable":
            words.append((ef.SYS_EXECUTABLE, ef.SYS_EXECUTABLE))
            continue
        if kind != "literal":
            return None
        try:
            value = ast.literal_eval(str(element.get("text", "")))
        except (ValueError, SyntaxError, MemoryError, RecursionError):
            return None
        if isinstance(value, bytes):
            value = value.decode("utf-8", "replace")
        if not isinstance(value, str):
            return None
        words.append((ef.LITERAL, value))
    return words


def _constant_argv(
    evidence: Sequence[Mapping[str, Any]],
    view: _View,
    reading: ef.Reading,
    programs: ef.Programs = ef.OPEN_TABLE,
) -> None:
    found = _own_proof(evidence, CONSTANT_ARGV, "constant_argv_v1")
    if found is None:
        view.add(PROOF_NOT_STORED, CONSTANT_ARGV, CONSTANT_ARGV, "evidence")
        return
    index, proof = found
    words = _argv(proof.get("elements") or [])
    where = f"evidence[{index}].elements"
    if not words:
        view.add(PROOF_NOT_READABLE, CONSTANT_ARGV, str(proof.get("program")), where)
        return
    if proof.get("shell") is True:
        if words[0][0] != ef.LITERAL:
            view.add(PROOF_NOT_READABLE, CONSTANT_ARGV, ef.SYS_EXECUTABLE, where)
            return
        view.take(
            ef.classify_shell_text(words[0][1], reading=reading, programs=programs),
            CONSTANT_ARGV,
            where,
        )
        return
    view.take(ef.classify_argv(words, reading=reading, programs=programs), CONSTANT_ARGV, where)


def _literal_command(
    evidence: Sequence[Mapping[str, Any]],
    view: _View,
    reading: ef.Reading,
    programs: ef.Programs = ef.OPEN_TABLE,
) -> None:
    found = _own_proof(evidence, LITERAL_COMMAND, "whole_command_literal_v1")
    command = found[1].get("resolved_command") if found else None
    if found is None or not isinstance(command, str):
        view.add(PROOF_NOT_STORED, LITERAL_COMMAND, LITERAL_COMMAND, "evidence")
        return
    where = f"evidence[{found[0]}].resolved_command"
    view.take(
        ef.classify_shell_text(command, reading=reading, programs=programs),
        LITERAL_COMMAND,
        where,
    )


def _constant_origin(evidence: Sequence[Mapping[str, Any]], view: _View) -> None:
    found = _own_proof(evidence, CONSTANT_ORIGIN, "const-origin-v1")
    if found is None:
        view.add(PROOF_NOT_STORED, CONSTANT_ORIGIN, CONSTANT_ORIGIN, "evidence")
        return
    index, proof = found
    forms = ", ".join(proof.get("forms") or []) or "literal"
    view.add(COMMAND_NOT_RECORDED, CONSTANT_ORIGIN, forms, f"evidence[{index}].forms")
    names = proof.get("names") or {}
    if names:
        view.add(
            FILE_LOCAL_BINDINGS,
            CONSTANT_ORIGIN,
            ", ".join(sorted(names)),
            f"evidence[{index}].names",
        )


def _javascript(rule: str, evidence: Sequence[Mapping[str, Any]], view: _View) -> None:
    index, item = next(
        ((i, e) for i, e in enumerate(evidence) if e.get("rule") == rule), (None, {})
    )
    call = item.get("call") or {}
    where = f"evidence[{index}].call" if index is not None else "evidence"
    applies = f"{call.get('path')}:{call.get('startLine')}" if call else rule
    view.add(COMMAND_NOT_RECORDED, rule, applies, where)


def _g6(record: Mapping[str, Any], view: _View) -> None:
    stored = [
        (f"reasons[{index}].g6.assumptions", assumption)
        for index, reason in enumerate(record.get("reasons") or [])
        for assumption in ((reason.get("g6") or {}).get("assumptions") or [])
    ]
    if not stored:
        stored = [("path_evidence_ledger.ASSUMPTIONS", dict(a)) for a in G6_ASSUMPTIONS]
    seen: set[str] = set()
    for where, assumption in stored:
        source_id = str(assumption.get("id"))
        if source_id in seen:
            continue
        seen.add(source_id)
        if assumption.get("status") == "checked_by_query":
            view.checked.append(
                {
                    "source_id": source_id,
                    "statement": assumption.get("statement"),
                    "derived_from": where,
                }
            )
            continue
        for kind in _G6_DECLARED.get(source_id, (DECLARED_BY_RULE,)):
            view.add(kind, G6_RULE, source_id, where)


def _g10(evidence: Sequence[Mapping[str, Any]], view: _View) -> None:
    entries = [
        (index, number, entry)
        for index, item in enumerate(evidence)
        if item.get("rule") == G10_RULE
        for number, entry in enumerate(item.get("proofs") or [])
    ]
    if not entries:
        view.add(PROOF_NOT_STORED, G10_RULE, G10_RULE, "evidence")
    for index, number, entry in entries:
        proof = entry.get("proof")
        where = f"evidence[{index}].proofs[{number}].proof"
        if not isinstance(proof, Mapping):
            view.add(PROOF_NOT_STORED, G10_RULE, str(entry.get("raw_id")), where)
            continue
        names = proof.get("names") or {}
        if names:
            view.add(FILE_LOCAL_BINDINGS, G10_RULE, ", ".join(sorted(names)), where + ".names")


def _g1_cwe(evidence: Sequence[Mapping[str, Any]], family: str | None) -> str:
    if family in FAMILY_CWE:
        return FAMILY_CWE[family]
    text = " ".join(
        str(part)
        for item in evidence
        if item.get("rule") == CODEQL_SAFETY_EVIDENCE
        for part in [*(item.get("baseline_rules") or []), item.get("evidence_rule")]
    ).lower()
    return "CWE-22" if "cwe-22" in text or "path" in text else "CWE-78"


def _not_filtered(record: Mapping[str, Any], base: dict[str, Any]) -> dict[str, Any]:
    return {**base, "applies": False, "kept_because": list(record.get("kept_because") or [])}


def derive(
    adjudication: Mapping[str, Any] | None,
    *,
    disposition: str,
    family: str | None = None,
    reading: ef.Reading = "posix",
    programs: ef.Programs = ef.OPEN_TABLE,
) -> dict[str, Any]:
    """The typed assumptions and the state of one unit's filter decision (module docstring)."""
    record: Mapping[str, Any] = adjudication or {}
    rules = [
        str(r) for r in (record.get("rules") or ([record["rule"]] if record.get("rule") else []))
    ]
    evidence = [e for e in (record.get("evidence") or []) if isinstance(e, Mapping)]
    base: dict[str, Any] = {
        "version": VERSION,
        "forms_version": (FORMS_VERSION if programs == ef.OPEN_TABLE else ef.CLOSED_FORMS_VERSION),
        "reading": reading,
        "applies": True,
        "modelled": True,
        "state": None,
        "rules": rules,
        "family": family,
        "weakness_scope": [],
        "validity_scope": None,
        "evidence": [
            {
                "rule": item.get("rule"),
                "tool": item.get("tool"),
                "kind": item.get("kind") or item.get("id"),
            }
            for item in evidence
        ],
        "assumptions": [],
        "gaps": [],
        "checked": [],
        "forms": [],
        "recorded_marker": record.get("assumptions"),
        "kept_because": [],
    }
    if disposition != "filtered" or record.get("status") != "filtered" or not rules:
        return _not_filtered(record, base)
    if any(rule not in _RULES for rule in rules):
        return {**base, "modelled": False}

    view = _View()
    scopes: list[dict[str, Any]] = []
    for rule in rules:
        cwe, extent, assessed, not_assessed = _RULES[rule]
        if rule == CODEQL_SAFETY_EVIDENCE:
            cwe = _g1_cwe(evidence, family)
            view.add(
                LIBRARY_MODEL,
                rule,
                str(next((e.get("evidence_rule") for e in evidence if e.get("rule") == rule), "")),
                "evidence.evidence_rule",
            )
        elif rule == CONSTANT_ARGV:
            _constant_argv(evidence, view, reading, programs)
        elif rule == LITERAL_COMMAND:
            _literal_command(evidence, view, reading, programs)
        elif rule == CONSTANT_ORIGIN:
            _constant_origin(evidence, view)
        elif rule in (JS_CONSTANT_COMMAND, JS_CONSTANT_OR_NUMERIC_COMMAND):
            _javascript(rule, evidence, view)
        elif rule == G6_RULE:
            _g6(record, view)
        elif rule == G10_RULE:
            _g10(evidence, view)
        scopes.append(
            {
                "rule": rule,
                "cwe": cwe,
                "extent": extent,
                "assessed": assessed,
                "not_assessed": list(not_assessed),
            }
        )

    partial = bool(record.get("partial_run")) or any(
        e.get("kind") == "partial_run_scope" for e in evidence
    )
    extents: list[str] = [str(s["extent"]) for s in scopes]
    extent = max(extents, key=lambda name: _EXTENT_ORDER[name])
    # A rule that may act on a partial run checks that every tool analysed the call's file, so
    # only evidence about the whole program would rest on the files that were analysed.
    if partial and extent == "analysed_program":
        view.add(ANALYSED_FILES_ONLY, rules[0], extent, "partial_run")
    unanalysed = sorted({str(f) for e in evidence for f in (e.get("unanalysed_files") or [])})
    not_recorded = (
        ["cwd", "stdin", "input"] if {CONSTANT_ARGV, CONSTANT_ORIGIN} & set(rules) else []
    )
    if view.gaps:
        state = NOT_ENOUGH_EVIDENCE
    elif view.assumptions:
        state = CONDITIONAL
    else:
        state = SAFE_ON_EVIDENCE
    return {
        **base,
        "state": state,
        "family": family,
        "weakness_scope": scopes,
        "validity_scope": {
            "extent": extent,
            "run": "this_run",
            "partial_run": partial,
            "unanalysed_files": unanalysed,
            "not_recorded": not_recorded,
        },
        "assumptions": view.assumptions,
        "gaps": view.gaps,
        "checked": view.checked,
        "forms": view.forms,
    }
