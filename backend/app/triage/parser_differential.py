"""Rule G7: cross-check two steps that interpret the same request Content-Type value (CWE-1471).

The detection query `st/cwe-1471-js/interpretation-pair` (rules/codeql/parser-differential-js-v0.1)
reports one result per *gate*: a validation or security step that decides on the request
Content-Type value. Its message describes the gate's condition and every *reader* of the same
package, a step that reads the body when it recognises the value, with the media types both name.
The query alone says that two steps interpret the same input; it does not say that they disagree.

This module decides that. It evaluates the described conditions on probe values derived from the
media-type grammar of RFC 9110 (`probes`) and looks for a value the gate does not recognise while a
reader still accepts it: the check is skipped and the body is still read. Such a value is a witness;
a unit with a witness stays in the review list with the two steps, the value and its class. A unit
whose gate recognises every probe that every reader accepts is filtered: the two interpretations
agree on the whole probe set. Anything the evaluator cannot decide (an operation or a regular
expression it does not model, a test of something other than the header that it cannot fix) keeps
the unit. A filtered unit is never deleted: its alert, the rule and the evidence stay with it.
Pure: no I/O; regular expressions of the scanned code are compiled, never its code run.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from app.triage.adjudicate import FILTERED, REVIEW, RUN_INCOMPLETE

CROSSCHECK_ADJUDICATION_VERSION = "adjudicate-v0.6"
FILTERED_DECISION = "F7_INTERPRETATIONS_AGREE"
PROBE_SET_VERSION = "rfc9110-media-type-v0.1"
CROSSCHECK_TOOL = "parser-differential-crosscheck"

# Reasons a unit stays in the review list.
DISAGREE = "interpreters_disagree"
UNDETERMINED = "crosscheck_undetermined"
NOT_A_PAIR = "not_an_interpretation_pair"

_KEPT = {
    RUN_INCOMPLETE: "Lượt chạy truy vấn phát hiện chưa hoàn tất nên không đối chiếu gì.",
    DISAGREE: "Hai bước diễn giải cùng giá trị Content-Type khác nhau: {witness}",
    UNDETERMINED: "Không đối chiếu được hết hai bước ({why}), nên mục được giữ để rà.",
    NOT_A_PAIR: "Cảnh báo này không mang mô tả của một cặp bước để đối chiếu.",
}
_FILTERED_REASON = (
    "Đã gạn khỏi danh sách rà chính: trên {probes} giá trị thử sinh từ ngữ pháp media-type "
    "(RFC 9110, {version}), bước kiểm tra ở {gate} nhận ra mọi giá trị mà {readers} bộ đọc "
    "của cùng gói nhận; không có giá trị nào bị bỏ qua kiểm tra mà body vẫn được đọc. Cảnh báo "
    "gốc được giữ để xem lại."
)

# The probe values (PROTOCOL-CWE1471.md, section 5). M is the media type both steps name.
BOUNDARY = "----stB0undary7"


def probes(media: str) -> list[tuple[str, str]]:
    """(class, value) for one media type, in a fixed order."""
    m = media
    if media == "multipart/form-data":
        key, value, other_key, other = "boundary", BOUNDARY, "charset", "charset=utf-8"
    else:
        key, value, other_key, other = "charset", "utf-8", "x-extra", "x-extra=1"
    base = f"{key}={value}"
    return [
        ("A0", m),
        ("A0", f"{m}; {base}"),
        ("A1", f"{m}; {base}; {other}"),
        ("A1", f"{m}; {other}; {base}"),
        ("A1", f"{m}; {base}; foo=bar"),
        ("A2", f"{m};{base}"),
        ("A2", f"{m};  {base}"),
        ("A2", f"{m};\t{base}"),
        ("U1", f"{m} ; {base}"),
        ("U1", f"{m}\t; {base}"),
        ("U2", f"{m};; {base}"),
        ("U2", f"{m}; {base};"),
        ("U3", f'{m}; {key}="{value}"'),
        ("U3", f'{m}; {base}; x="a;b"'),
        ("U4", f"{m}; {base}; x_y=1"),
        ("U4", f"{m}; {base}; x.y=1"),
        ("U5", f"{m.upper()}; {base}"),
        ("U5", f"{m}; {key.upper()}={value}"),
        ("M1", f"{m} {other}"),
        ("M1", f"{m}\t{other}"),
        ("M1", f"{m}; {other_key}"),
        ("M1", f"{m}; {other_key}="),
    ]


class Undetermined(Exception):
    """The evaluator cannot decide this condition on this value."""


# --- reading the query's message --------------------------------------------------------------

Node = tuple[Any, ...]


def _unescape_outside(text: str) -> str:
    """Undo the SARIF message escaping of `[` and `]` (CodeQL writes `\\[` and `\\]`)."""
    out: list[str] = []
    i = 0
    quoted = False
    while i < len(text):
        ch = text[i]
        if quoted:
            if ch == "\\" and i + 1 < len(text):
                nxt = text[i + 1]
                # Inside a string literal of the description: \\ and \" are its own escapes,
                # \[ and \] come from the message escaping.
                out.append(ch + nxt if nxt in '\\"' else nxt)
                i += 2
                continue
            if ch == '"':
                quoted = False
            out.append(ch)
        else:
            if ch == "\\" and i + 1 < len(text) and text[i + 1] in "[]":
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                quoted = True
            out.append(ch)
        i += 1
    return "".join(out)


def _parse_sexpr(text: str, start: int) -> tuple[Node, int]:
    """One description expression at `start`; returns it and the index after it."""
    if text[start] != "(":
        raise ValueError(f"expected '(' at {start}")
    items: list[Any] = []
    i = start + 1
    while True:
        while i < len(text) and text[i] == " ":
            i += 1
        if i >= len(text):
            raise ValueError("unterminated expression")
        ch = text[i]
        if ch == ")":
            return tuple(items), i + 1
        if ch == "(":
            node, i = _parse_sexpr(text, i)
            items.append(node)
        elif ch == '"':
            j = i + 1
            chars: list[str] = []
            while True:
                if j >= len(text):
                    raise ValueError("unterminated string")
                if text[j] == "\\":
                    chars.append(text[j + 1])
                    j += 2
                    continue
                if text[j] == '"':
                    break
                chars.append(text[j])
                j += 1
            items.append("".join(chars))
            i = j + 1
        else:
            j = i
            while j < len(text) and text[j] not in " ()":
                j += 1
            word = text[i:j]
            items.append(int(word) if re.fullmatch(r"-?\d+", word) else word)
            i = j


@dataclass(frozen=True)
class Reader:
    at: str
    media: tuple[str, ...]
    condition: Node


@dataclass(frozen=True)
class Pair:
    role: str
    gate: Node
    readers: tuple[Reader, ...]


def parse_pair(message: str) -> Pair:
    """The gate and readers that a result of the interpretation-pair query describes."""
    text = _unescape_outside(message)
    marker = text.find("Evidence: gate-role=")
    if marker < 0:
        raise ValueError("no evidence in message")
    i = marker + len("Evidence: gate-role=")
    end = text.index(";", i)
    role = text[i:end]
    i = text.index("gate=", end) + len("gate=")
    gate, i = _parse_sexpr(text, i)
    i = text.index("readers=", i) + len("readers=")
    readers: list[Reader] = []
    while True:
        bracket = text.index("[", i)
        at = text[i:bracket]
        close = text.index("]=", bracket)
        media = tuple(m for m in text[bracket + 1 : close].split(",") if m)
        condition, i = _parse_sexpr(text, close + 2)
        readers.append(Reader(at, media, condition))
        if text.startswith(" | ", i):
            i += 3
            continue
        break
    if role not in ("skip-gate", "reject-gate") or not readers:
        raise ValueError("not a gate with readers")
    return Pair(role, gate, tuple(readers))


# --- evaluating a description on a value ------------------------------------------------------

_JS_WHITESPACE = " \t\n\r\x0b\x0c ﻿  "
_UNSUPPORTED_REGEX = re.compile(r"\(\?<|\\[kpPc]|\\[1-9]|\\u\{|\[\^?\]")


def _compile(source: str, flags: str) -> re.Pattern[str]:
    """A Python pattern with the meaning of the JavaScript one on ASCII values without line breaks.

    Only flag `i` is modelled; `g` and `y` make `test` stateful, the others change what `.`, `^`,
    `$` or classes mean. Named groups, lookbehind, backreferences, property escapes and empty
    classes are not modelled either.
    """
    if set(flags) - {"i"}:
        raise Undetermined(f"regular expression flags {flags!r}")
    if _UNSUPPORTED_REGEX.search(source):
        raise Undetermined("regular expression construct")
    try:
        return re.compile(source, re.ASCII | (re.IGNORECASE if "i" in flags else 0))
    except re.error as exc:
        raise Undetermined(f"regular expression: {exc}") from exc


def _value(node: Node, ct: str) -> Any:
    op = node[0]
    if op == "ct":
        return ct
    if op == "default":
        inner = _value(node[2], ct)
        return inner if inner else node[1]
    if op == "index":
        base = _value(node[2], ct)
        if not isinstance(base, list):
            raise Undetermined("index of a non-array")
        return base[node[1]] if 0 <= node[1] < len(base) else None
    base = _value(node[-1], ct)
    if not isinstance(base, str):
        raise Undetermined(f"{op} of a non-string")
    if op == "split":
        if node[1] == "":
            raise Undetermined("split on an empty separator")
        return base.split(node[1])
    if op == "split-re":
        return [part for part in _compile(node[1], node[2]).split(base) if part is not None]
    if op == "trim":
        return base.strip(_JS_WHITESPACE)
    if op == "trim-start":
        return base.lstrip(_JS_WHITESPACE)
    if op == "trim-end":
        return base.rstrip(_JS_WHITESPACE)
    if op == "lower":
        return base.lower()
    if op == "upper":
        return base.upper()
    if op == "slice":
        return base[node[1] : node[2]]
    raise Undetermined(f"operation {op}")


def _string(node: Node, ct: str) -> str:
    value = _value(node, ct)
    if not isinstance(value, str):
        raise Undetermined("a test of a value that is not a string")
    return value


def _holds(node: Node, ct: str, other: bool | None) -> bool:
    """Whether the condition holds for `ct`; `(other)` takes `other`, or is undetermined."""
    op = node[0]
    if op == "and":
        return _holds(node[1], ct, other) and _holds(node[2], ct, other)
    if op == "or":
        return _holds(node[1], ct, other) or _holds(node[2], ct, other)
    if op == "not":
        return not _holds(node[1], ct, other)
    if op == "other":
        if other is None:
            raise Undetermined("a test of something other than the header")
        return other
    if op == "present":
        return bool(_value(node[1], ct))
    if op == "test":
        return _compile(node[1], node[2]).search(_string(node[3], ct)) is not None
    if op == "eq":
        return _string(node[2], ct) == str(node[1])
    if op == "starts":
        return _string(node[2], ct).startswith(node[1])
    if op == "ends":
        return _string(node[2], ct).endswith(node[1])
    if op == "includes":
        return node[1] in _string(node[2], ct)
    raise Undetermined(f"condition {op}")


def _others_only_in_conjunctions(node: Node, positive: bool = True) -> bool:
    """`(other)` appears only as an operand of `and` chains, never under `or` or `not`."""
    op = node[0]
    if op == "other":
        return positive
    if op == "and":
        return all(_others_only_in_conjunctions(child, positive) for child in node[1:])
    if op in ("or", "not"):
        return all(_others_only_in_conjunctions(child, False) for child in node[1:])
    return True


def gate_recognises(role: str, gate: Node, ct: str) -> bool:
    """Whether the gate applies its check to `ct`.

    A skip-gate skips reading and validating when its condition holds; it recognises `ct` when
    the condition does not hold. A reject-gate rejects when its condition holds; with every test of
    something else (method, origin) set so that the check would fire, it recognises `ct` when the
    condition holds. Such tests are only fixed this way inside `and` chains.
    """
    if role == "skip-gate":
        return not _holds(gate, ct, None)
    if not _others_only_in_conjunctions(gate):
        raise Undetermined("a test of something else outside an `and` chain")
    return _holds(gate, ct, True)


def reader_accepts(reader: Node, ct: str) -> bool:
    return _holds(reader, ct, None)


def crosscheck(pair: Pair) -> dict[str, Any]:
    """Witnesses (gate does not recognise, reader accepts), the reverse cases, and the outcome."""
    witnesses: list[dict[str, Any]] = []
    reverse: list[dict[str, Any]] = []
    undetermined: list[str] = []
    evaluated = 0
    for reader in pair.readers:
        for media in reader.media:
            for cls, value in probes(media):
                try:
                    recognised = gate_recognises(pair.role, pair.gate, value)
                    accepted = reader_accepts(reader.condition, value)
                except Undetermined as exc:
                    undetermined.append(f"{reader.at}: {exc}")
                    continue
                evaluated += 1
                record = {"reader": reader.at, "media": media, "class": cls, "value": value}
                if not recognised and accepted:
                    witnesses.append(record)
                elif recognised and not accepted:
                    reverse.append(record)
    outcome = "inconsistent" if witnesses else "undetermined" if undetermined else "consistent"
    return {
        "outcome": outcome,
        "probe_set": PROBE_SET_VERSION,
        "probes_evaluated": evaluated,
        "witnesses": witnesses,
        "reverse": reverse,
        "undetermined": sorted(set(undetermined)),
        "classes": sorted({w["class"] for w in witnesses}),
    }


def _witness_text(gate_at: str, result: Mapping[str, Any]) -> str:
    first: dict[str, Mapping[str, Any]] = {}
    for witness in result["witnesses"]:
        first.setdefault(witness["class"], witness)
    parts = [
        f"lớp {cls}: bước kiểm tra ở {gate_at} không nhận {w['value']!r} mà bộ đọc ở {w['reader']} "
        "vẫn nhận"
        for cls, w in sorted(first.items())
    ]
    return "; ".join(parts) + f" ({len(result['witnesses'])} giá trị thử)."


Finding = Mapping[str, Any]


def adjudicate_interpretation_pairs(
    units: Sequence[Mapping[str, Any]],
    assessments: Sequence[Mapping[str, Any]],
    *,
    findings: Sequence[Finding],
    complete: bool,
    rule: str,
    pair_rule: str,
    query_sha256: Mapping[str, str],
    detection_pass: str,
) -> list[dict[str, Any]]:
    """The detection assessments of `units`, each filtered by rule G7 or kept with its reason."""
    by_raw_id = {finding["raw_id"]: finding for finding in findings}
    decided: list[dict[str, Any]] = []
    for unit, assessment in zip(units, assessments, strict=True):
        if assessment["unit_id"] != unit["unit_id"]:
            raise ValueError("Units and assessments are not in the same order")
        reported = [by_raw_id[raw_id] for raw_id in unit["raw_finding_ids"]]
        gate_at = f"{unit.get('path')}:{(unit.get('reported_region') or {}).get('startLine')}"
        common: dict[str, Any] = {
            "rule": rule,
            "tool": CROSSCHECK_TOOL,
            "pass": detection_pass,
            "pair_rule": pair_rule,
            "query_sha256": dict(query_sha256),
            "probe_set": PROBE_SET_VERSION,
            "gate": gate_at,
            "pair_raw_ids": [finding["raw_id"] for finding in reported],
        }
        reason: str | None = None
        result: dict[str, Any] | None = None
        detail = ""
        if not complete:
            reason = RUN_INCOMPLETE
        elif not reported or any(finding["rule_id"] != pair_rule for finding in reported):
            reason = NOT_A_PAIR
        else:
            results = []
            for finding in reported:
                try:
                    results.append(crosscheck(parse_pair(str(finding.get("message") or ""))))
                except (ValueError, IndexError):
                    results = []
                    break
            if not results:
                reason = NOT_A_PAIR
            else:
                # One unit is one gate; several results there are read together.
                result = {
                    "outcome": "inconsistent"
                    if any(r["outcome"] == "inconsistent" for r in results)
                    else "undetermined"
                    if any(r["outcome"] == "undetermined" for r in results)
                    else "consistent",
                    "probe_set": PROBE_SET_VERSION,
                    "probes_evaluated": sum(r["probes_evaluated"] for r in results),
                    "witnesses": [w for r in results for w in r["witnesses"]],
                    "reverse": [w for r in results for w in r["reverse"]],
                    "undetermined": sorted({u for r in results for u in r["undetermined"]}),
                    "classes": sorted({c for r in results for c in r["classes"]}),
                    "readers": sorted(
                        {w for f in reported for w in _reader_sites(str(f.get("message") or ""))}
                    ),
                }
                if result["outcome"] == "inconsistent":
                    reason = DISAGREE
                    detail = _witness_text(gate_at, result)
                elif result["outcome"] == "undetermined":
                    reason = UNDETERMINED
                    detail = "; ".join(result["undetermined"][:3])
        outcome = result["outcome"] if result else None
        predicate_values = {
            **assessment["predicate_values"],
            "crosscheck_evaluated": outcome in ("consistent", "inconsistent"),
            "interpretations_agree": outcome == "consistent",
            "interpretations_disagree": outcome == "inconsistent",
        }
        examined = {**common, "crosscheck": result}
        if reason is not None:
            kept_text = _KEPT[reason].format(witness=detail, why=detail)
            text = assessment["reason"] + " " + kept_text
            decided.append(
                {
                    **assessment,
                    "matched_conditions": ["detected", reason],
                    "reason": text,
                    "predicate_values": predicate_values,
                    "unknown_fields": ["priority_policy"],
                    "disposition": REVIEW,
                    "adjudication": {
                        "version": CROSSCHECK_ADJUDICATION_VERSION,
                        "status": "kept",
                        "rule": None,
                        "rules": [],
                        "kept_because": [reason],
                        "reason": text,
                        "evidence": [],
                        "examined": examined,
                    },
                }
            )
            continue
        assert result is not None
        text = _FILTERED_REASON.format(
            probes=result["probes_evaluated"],
            version=PROBE_SET_VERSION,
            gate=gate_at,
            readers=len(result["readers"]),
        )
        decided.append(
            {
                **assessment,
                "decision_id": FILTERED_DECISION,
                "matched_conditions": ["detected", "interpretations_agree"],
                "reason": text,
                "predicate_values": predicate_values,
                "unknown_fields": ["priority_policy"],
                "disposition": FILTERED,
                "adjudication": {
                    "version": CROSSCHECK_ADJUDICATION_VERSION,
                    "status": "filtered",
                    "rule": rule,
                    "rules": [rule],
                    "kept_because": [],
                    "reason": text,
                    "evidence": [
                        {
                            **common,
                            "kind": "interpretations_agree",
                            "probes_evaluated": result["probes_evaluated"],
                            "readers": result["readers"],
                            "reverse": result["reverse"],
                            "refuted_raw_ids": list(unit["raw_finding_ids"]),
                        }
                    ],
                    "examined": examined,
                },
            }
        )
    return decided


def _reader_sites(message: str) -> list[str]:
    try:
        return [reader.at for reader in parse_pair(message).readers]
    except (ValueError, IndexError):
        return []
