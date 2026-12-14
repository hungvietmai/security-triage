"""JavaScript sink reader v2 (`javascript-sinks-v2`, CF-10): v1, and a lexer where v1 cannot split.

Reader v1 (`app.triage.sinks_javascript`) splits a located call into callee and arguments by
following quotes and brackets only. A comment, a string or a regular-expression literal holding a
bracket in the argument list (`cp.exec(req.query.cmd /* ) */, done)`) makes v1 leave the call out,
so the run becomes partial and the call's alerts fall apart, or keep it with unknown arguments.

v2 reads every call whose arguments v1 splits exactly as v1 does: same callee, arguments, kinds and
spans. Any other located call is split by `_lex`, which follows JavaScript's tokens: strings,
template literals with nested substitutions, line and block comments, regular-expression literals
and brackets of each kind. A `/` whose reading (division, or the start of a regular expression) the
token before it does not settle (after `)`, `}`, `++`, `--` or a contextual keyword) is read both
ways, and the text is split only when both readings give the same structure. Anything uncertain
(two readings that differ, a bracket closing another kind, an unterminated string, comment,
template or regular expression, a backslash outside a literal) keeps the call LOCATED, with its
span and `arguments_unknown`, so no proof can use its arguments. Only a located text in which no
callee followed by an argument list can be found is still left out as unreadable (the caller then
makes the run partial, as with v1).

Selected by the language-config key `"javascript_locator": "javascript-sinks-v2"`. The profile
loader refuses that key on a config whose rules could filter (app.scanners.profile, CF-10): an
alert inside a callback is still attributed to the enclosing located call by containment.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import cast

from app.triage.sinks_javascript import (
    _LOCATOR_RULE,
    _arguments,
    _call_parts,
    _canonical_kind,
    _has_unsplittable_syntax,
    _kind,
    _line_col_for_byte,
    _point,
    _slice_utf8,
    _span,
)
from app.triage.types import SinkArgument, SinkRecord

# The value of the language-config key that selects this reader (app.scanners.profile names the
# same value in JAVASCRIPT_LOCATORS).
JAVASCRIPT_LOCATOR_V2 = "javascript-sinks-v2"

_LINE_TERMINATORS = "\n\r\u2028\u2029"
# What the token before a `/` says about it.
_REGEX = "regex"  # an operator, an opening bracket, `,`, `;` or a keyword: a regular expression
_DIVISION = "division"  # a name, a number, a literal or `]`: division
_EITHER = "either"  # `)`, `}`, `++`, `--` or a contextual keyword: read both ways
# Reserved words after which `/` starts a regular expression (not after `.`: then a property).
_REGEX_WORDS = frozenset(
    {
        "return",
        "typeof",
        "case",
        "in",
        "void",
        "delete",
        "new",
        "instanceof",
        "throw",
        "else",
        "do",
    }
)
# Words that are keywords in some places and names in others.
_EITHER_WORDS = frozenset({"of", "yield", "await"})
# A text with more readings to compare than this is uncertain.
_MAX_FORKS = 8
# The callee of a call whose arguments cannot be split: `cp.exec`, `exec`, `(0, cp.exec)` or
# `require('child_process').exec`, followed by the argument list's opening parenthesis.
_NAME = r"[A-Za-z_$][\w$]*"
_MEMBERS = rf"{_NAME}(?:\s*\??\.\s*{_NAME})*"
_CALLEE = re.compile(
    r"\s*(?P<callee>"
    rf"\(\s*0\s*,\s*{_MEMBERS}\s*\)"
    rf"|require\(\s*(?:'[^'\\\n]*'|\"[^\"\\\n]*\")\s*\)(?:\s*\.\s*{_NAME})+"
    rf"|{_MEMBERS}"
    r")\s*\("
)


class _Uncertain(Exception):
    """The text cannot be split with certainty."""


@dataclass(frozen=True, slots=True)
class _Structure:
    """What one reading of a text found: bracket pairs, commas and comments, by position.

    `pairs` maps each opening bracket (`(`, `[`, `{`, a template's backtick or its `${`) to its
    closing position; `commas` holds (position, position of the innermost enclosing opening
    bracket, or -1); `comments` holds (start, end) of each comment.
    """

    pairs: tuple[tuple[int, int], ...]
    commas: tuple[tuple[int, int], ...]
    comments: tuple[tuple[int, int], ...]


@dataclass(slots=True)
class _State:
    stack: list[tuple[str, int]]
    pairs: dict[int, int]
    commas: list[tuple[int, int]]
    comments: list[tuple[int, int]]
    slash: str  # how a `/` met now reads: _REGEX, _DIVISION or _EITHER
    last: str  # the last significant character in code, for property names after `.`

    def copy(self, *, slash: str, last: str) -> _State:
        return _State(
            list(self.stack), dict(self.pairs), list(self.commas), list(self.comments), slash, last
        )

    def structure(self) -> _Structure:
        return _Structure(
            tuple(sorted(self.pairs.items())), tuple(self.commas), tuple(self.comments)
        )


def _string_end(text: str, start: int) -> int:
    quote = text[start]
    index = start + 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            # An escape, or a line continuation (also over CR LF).
            index += 3 if text[index + 1 : index + 3] == "\r\n" else 2
            continue
        if char == quote:
            return index + 1
        if char in "\n\r":
            raise _Uncertain
        index += 1
    raise _Uncertain


def _regex_end(text: str, start: int) -> int | None:
    """The end of a regular-expression literal starting at `start`, or None if it cannot be one."""
    index = start + 1
    in_class = False
    while index < len(text):
        char = text[index]
        if char in _LINE_TERMINATORS:
            return None
        if char == "\\":
            if index + 1 >= len(text) or text[index + 1] in _LINE_TERMINATORS:
                return None
            index += 2
            continue
        if char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif char == "/" and not in_class:
            index += 1
            while index < len(text) and (text[index].isalnum() or text[index] in "_$"):
                index += 1
            return index
        index += 1
    return None


def _is_name_char(char: str) -> bool:
    return char.isalnum() or char in "_$" or ord(char) > 127


def _walk(text: str, index: int, state: _State, forks: list[int]) -> _Structure:
    """Read `text` from `index` on; raise `_Uncertain` when it cannot be read with certainty."""
    size = len(text)
    while index < size:
        char = text[index]
        if state.stack and state.stack[-1][0] == "`":
            # Template text: only an escape, the closing backtick or `${` mean anything.
            if char == "\\":
                index += 2
            elif char == "`":
                opened = state.stack.pop()[1]
                state.pairs[opened] = index
                state.slash, state.last = _DIVISION, char
                index += 1
            elif text.startswith("${", index):
                state.stack.append(("${", index))
                state.slash, state.last = _REGEX, "{"
                index += 2
            else:
                index += 1
            continue
        if char.isspace():
            index += 1
            continue
        if text.startswith("//", index):
            end = index + 2
            while end < size and text[end] not in _LINE_TERMINATORS:
                end += 1
            state.comments.append((index, end))
            index = end
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            if end < 0:
                raise _Uncertain
            state.comments.append((index, end + 2))
            index = end + 2
            continue
        if char == "/":
            regex_end = _regex_end(text, index) if state.slash != _DIVISION else None
            if state.slash == _REGEX:
                if regex_end is None:
                    raise _Uncertain
                state.slash, state.last = _DIVISION, "/"
                index = regex_end
                continue
            if state.slash == _EITHER and regex_end is not None:
                forks[0] += 1
                if forks[0] > _MAX_FORKS:
                    raise _Uncertain
                divided = _try_walk(text, index + 1, state.copy(slash=_REGEX, last="/"), forks)
                matched = _try_walk(text, regex_end, state.copy(slash=_DIVISION, last="/"), forks)
                if divided is None or divided != matched:
                    raise _Uncertain
                return divided
            # Division (or `/=`): an operator, after which `/` starts a regular expression.
            state.slash, state.last = _REGEX, "/"
            index += 1
            continue
        if char in "'\"":
            index = _string_end(text, index)
            state.slash, state.last = _DIVISION, char
            continue
        if char == "`":
            state.stack.append(("`", index))
            index += 1
            continue
        if char in "([{":
            state.stack.append((char, index))
            state.slash, state.last = _REGEX, char
            index += 1
            continue
        if char in ")]}":
            if char == "}" and state.stack and state.stack[-1][0] == "${":
                # The end of a template substitution: back to the template's text.
                opened = state.stack.pop()[1]
                state.pairs[opened] = index
                index += 1
                continue
            expected = {")": "(", "]": "[", "}": "{"}[char]
            if not state.stack or state.stack[-1][0] != expected:
                raise _Uncertain
            opened = state.stack.pop()[1]
            state.pairs[opened] = index
            state.slash, state.last = (_DIVISION if char == "]" else _EITHER), char
            index += 1
            continue
        if char == ",":
            state.commas.append((index, state.stack[-1][1] if state.stack else -1))
            state.slash, state.last = _REGEX, char
            index += 1
            continue
        if char.isdigit() or (
            char == "." and index + 1 < size and text[index + 1].isdigit() and state.last != "."
        ):
            index += 1
            while index < size and (text[index].isalnum() or text[index] in "_."):
                index += 1
            state.slash, state.last = _DIVISION, "0"
            continue
        if char.isalpha() or char in "_$#" or ord(char) > 127:
            end = index + 1
            while end < size and _is_name_char(text[end]):
                end += 1
            word = text[index:end]
            if state.last == ".":
                state.slash = _DIVISION  # a property name
            elif word in _REGEX_WORDS:
                state.slash = _REGEX
            elif word in _EITHER_WORDS:
                state.slash = _EITHER
            else:
                state.slash = _DIVISION
            state.last = "a"
            index = end
            continue
        if char in "+-" and text.startswith(char * 2, index):
            # `x++ / 2` divides; `++/re/.lastIndex` would not: read both ways.
            state.slash, state.last = _EITHER, char
            index += 2
            continue
        if char == "\\":
            # A Unicode escape in a name (a backslash, then `u` and hex digits): not read here.
            raise _Uncertain
        # Any other operator or punctuator: a `/` after it starts a regular expression.
        state.slash, state.last = _REGEX, char
        index += 1
    if state.stack:
        raise _Uncertain
    return state.structure()


def _try_walk(text: str, index: int, state: _State, forks: list[int]) -> _Structure | None:
    try:
        return _walk(text, index, state, forks)
    except _Uncertain:
        return None


def _lex(text: str) -> _Structure | None:
    """The structure of `text` when every reading of it gives the same one, else None."""
    state = _State(stack=[], pairs={}, commas=[], comments=[], slash=_REGEX, last="")
    return _try_walk(text, 0, state, [0])


def _without_comments(
    text: str, start: int, end: int, comments: tuple[tuple[int, int], ...]
) -> str:
    kept = []
    index = start
    for left, right in comments:
        if right <= start or left >= end:
            continue
        kept.append(text[index:left])
        index = right
    kept.append(text[index:end])
    return "".join(kept)


@dataclass(frozen=True, slots=True)
class _Split:
    callee: str
    ranges: list[tuple[int, int]]
    pairs: dict[int, int]


def _split(call: str) -> _Split | None:
    """Callee and argument ranges of a call, read by `_lex`; None when anything is uncertain."""
    structure = _lex(call)
    if structure is None:
        return None
    pairs = dict(structure.pairs)
    last = len(call.rstrip()) - 1
    if last < 0 or call[last] != ")":
        return None
    open_index = next((left for left, right in pairs.items() if right == last), None)
    if open_index is None or call[open_index] != "(":
        return None
    callee = _without_comments(call, 0, open_index, structure.comments).strip()
    if not callee:
        return None
    cuts = [index for index, owner in structure.commas if owner == open_index]
    bounds = [open_index + 1, *(cut + 1 for cut in cuts)]
    ends = [*cuts, last]
    ranges: list[tuple[int, int]] = []
    for position, (start, end) in enumerate(zip(bounds, ends, strict=True)):
        if _without_comments(call, start, end, structure.comments).strip():
            ranges.append((start, end))
        elif position < len(cuts):
            # `f(a, , b)` is not JavaScript: nothing here is certain.
            return None
        # A last range without a token is the trailing comma of `f(a, b,)`.
    return _Split(callee=callee, ranges=ranges, pairs=pairs)


def _split_arguments(
    source: str, call: str, call_start_byte: int, split: _Split
) -> list[SinkArgument] | None:
    """The arguments of a split call, recorded as v1 records them.

    None when an argument starting with `[` is not one array literal (v1's rule, kept).
    """
    args: list[SinkArgument] = []
    for position, (start, end) in enumerate(split.ranges):
        raw = call[start:end]
        clean_start = start + len(raw) - len(raw.lstrip())
        clean_end = start + len(raw.rstrip())
        text = call[clean_start:clean_end]
        if text.startswith("[") and split.pairs.get(clean_start) != clean_end - 1:
            return None
        absolute_start = call_start_byte + len(call[:clean_start].encode("utf-8"))
        absolute_end = call_start_byte + len(call[:clean_end].encode("utf-8"))
        start_line, start_col = _line_col_for_byte(source, absolute_start)
        end_line, end_col = _line_col_for_byte(source, absolute_end)
        value_kind, literal_bool = _kind(text)
        args.append(
            {
                "position": position,
                "keyword": None,
                "span": {
                    "startLine": start_line,
                    "startColumn": start_col,
                    "endLine": end_line,
                    "endColumn": end_col,
                },
                "text": text,
                "value_kind": value_kind,
                "literal_bool": literal_bool,
            }
        )
    return args


def _unknown_callee(call: str) -> str | None:
    """The callee of a call whose arguments are uncertain: v1's reading, else a plain prefix.

    A call expression ends with its argument list: a text that does not end with `)` is none.
    """
    if not call.rstrip().endswith(")"):
        return None
    parts = _call_parts(call, strict=False)
    if parts is not None:
        return parts[0]
    match = _CALLEE.match(call)
    return match.group("callee").strip() if match else None


def read_javascript_sink_output_v2(
    payload: str,
    sources: Mapping[str, str],
) -> tuple[list[SinkRecord], list[tuple[str, int]]]:
    """Sink records of the locator's Semgrep JSON, and the (path, start line) of texts not read.

    As `sinks_javascript.read_javascript_sink_output`, with the module docstring's split for
    calls v1 cannot split. Malformed locator output raises `ValueError`, as with v1.
    """
    unreadable: list[tuple[str, int]] = []
    decoded = cast(object, json.loads(payload))
    if not isinstance(decoded, dict):
        raise ValueError("Semgrep locator output must be an object")
    results = cast(dict[object, object], decoded).get("results")
    if not isinstance(results, list):
        raise ValueError("Semgrep locator output must contain results")

    sinks: list[SinkRecord] = []
    for value in cast(list[object], results):
        if not isinstance(value, dict):
            raise ValueError("Semgrep result must be an object")
        result = cast(dict[object, object], value)
        check_id = result.get("check_id")
        path = result.get("path")
        if not isinstance(check_id, str) or not _LOCATOR_RULE.search(check_id):
            raise ValueError("Unexpected JavaScript sink-locator rule")
        if not isinstance(path, str) or path not in sources:
            raise ValueError("Semgrep result path is missing from source contents")
        start = _point(result.get("start"), name="start")
        end = _point(result.get("end"), name="end")
        source = sources[path]
        call = _slice_utf8(source, start[2], end[2])

        arguments: list[SinkArgument] | None = None
        callee: str | None = None
        parts = _call_parts(call, strict=False)
        if parts is not None and not _has_unsplittable_syntax(call):
            # v1 splits it: read exactly as v1 reads it.
            callee = parts[0]
            arguments = _arguments(source, call, start[2], parts[1], parts[2])
        if arguments is None:
            split = _split(call)
            if split is not None:
                callee = split.callee
                arguments = _split_arguments(source, call, start[2], split)
            elif callee is None:
                callee = _unknown_callee(call)
        if callee is None:
            # Not a call at all: left out, and the caller makes the run partial (as v1).
            unreadable.append((path, start[0]))
            continue
        record: SinkRecord = {
            "path": path,
            "span": _span(start, end),
            "callee": callee,
            "sink_kind": _canonical_kind(check_id, callee, source),
            "args": arguments or [],
        }
        if arguments is None:
            record["arguments_unknown"] = True
        sinks.append(record)

    # Two locator rules can describe one call in different ways; a call is one sink (as v1).
    unique: dict[tuple[str, int, int, int, int], SinkRecord] = {}
    for sink in sinks:
        span = sink["span"]
        key = (
            sink["path"],
            span["startLine"],
            span["startColumn"],
            span["endLine"],
            span["endColumn"],
        )
        known = unique.get(key)
        if known is None or known["sink_kind"] == "child_process.unresolved":
            unique[key] = sink
    ordered = sorted(
        unique.values(),
        key=lambda item: (
            item["path"],
            item["span"]["startLine"],
            item["span"]["startColumn"],
            item["span"]["endLine"],
            item["span"]["endColumn"],
            item["sink_kind"],
        ),
    )
    return ordered, sorted(set(unreadable))
