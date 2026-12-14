"""JavaScript sink reader v2 (`javascript-sinks-v2`, CF-10): a lexer decides argument boundaries.

Reader v1 (`app.triage.sinks_javascript`) splits a located call into callee and arguments by
following quotes and brackets only. A comment, a string or a regular-expression literal holding a
bracket in the argument list (`cp.exec(req.query.cmd /* ) */, done)`) makes v1 leave the call out,
so the run becomes partial and the call's alerts fall apart, or keep it with unknown arguments.

v2 splits a located call with `_lex`, below, and gives v1's record (same callee, arguments, kinds
and spans) where v1 splits the call at the same boundaries. After an independent review
(15/12/2026, docs/plans/app-completion-cf10.md section 12) and a differential check against
@babel/parser (section 13), a split is used only when:

- the call's text holds no HTML-like comment (ECMAScript Annex B: `<!--` anywhere, `-->` at the
  start of a line): neither reader knows these comments, and a `)` hidden in one pairs the call's
  last `)` with a bracket the comment also hides;
- the text before its argument list (comments aside) is a callee shape the locator reports
  (`_CALLEE_SHAPE`);
- `_lex` reads it with certainty. Where v1 cuts elsewhere, the lexer's split is used: v1 takes a
  quote inside a template's `${}` for the end of the template, or inside a regular expression
  after `if (x)` for the start of a string, and makes a slot holding only a comment
  (`f(a, /* c */)`) an argument. Where `_lex` cannot settle the text, v1's record is still used
  if a second reading that also knows which `)` ends a call's arguments, a parenthesized
  expression or a statement head (`_lex(..., heads=True)`, `_after_parenthesis`) is certain and
  cuts where v1 cuts; this reading only confirms v1, it never supplies a split of its own.

The `?.` of an optional call (`cp.exec?.(cmd)`) is left out when the sink kind is resolved. The
same defects stay in v1 on purpose: every profile without the reader key reads as before.

`_lex` follows JavaScript's tokens: strings, template literals with nested substitutions, line and
block comments, regular-expression literals and brackets of each kind. A `/` whose reading
(division, or the start of a regular expression) the token before it does not settle (after `)`,
`}`, `++`, `--`, a contextual keyword, a postfix `!` or a `>` that may close type arguments) is read
both ways, and the text is split only when both readings give the same structure. Anything
uncertain keeps the call LOCATED, with its span and `arguments_unknown`, so no proof can use its
arguments: two readings that differ, a bracket closing another kind, an unterminated string,
comment, template or regular expression, a backslash or a non-ASCII character outside a literal, a
`<` where an operand is expected (JSX, a TypeScript assertion), a `<` followed by what may open a
JSX tag or a type after a token that leaves that open (`)`, `}`, `await`, `yield`, a comparison's
`>`), and an argument-list comma between a `<` and a `>` (TypeScript type arguments:
`new Map<string, number>()`); for the last two the lexer still gives the callee. Only a located
text in which no callee followed by an argument list can be found is still left out as unreadable
(the caller then makes the run partial, as with v1).

Selected by the language-config key `"javascript_locator": "javascript-sinks-v2"`. The profile
loader refuses that key on a config whose rules could filter (app.scanners.profile, CF-10): an
alert inside a callback is still attributed to the enclosing located call by containment.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import cast

from app.triage.sinks_javascript import (
    _LOCATOR_RULE,
    _argument_ranges,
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
# A postfix `!` (TypeScript's non-null assertion) or a `>` that may close type arguments: read
# both ways, and, as after an operator, uncertain when no regular expression can start here.
_BOTH = "both"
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
# Words that are keywords in some places and names in others, and reserved words after which `/`
# would start a regular expression but which this reader read as names before the review of 15/12
# (read both ways, so the change can only make a reading uncertain).
_EITHER_WORDS = frozenset(
    {"of", "yield", "await", "break", "continue", "debugger", "extends", "default"}
)
# Statement heads after whose `)` a `/` starts a regular expression (`if (x) /re/.test(y)`).
_HEAD_WORDS = frozenset({"if", "while", "for", "with"})
# Words before a `(` that does not open a call's argument list, or whose `)` a TypeScript parser
# may end a statement with: the `)` keeps both readings (`_lex(..., heads=True)`).
_NOT_CALLEES = (
    _REGEX_WORDS
    | _EITHER_WORDS
    | _HEAD_WORDS
    | {"switch", "catch", "function", "class", "const", "let", "var", "import", "export"}
    | {"as", "satisfies", "keyof", "infer", "is", "asserts", "readonly", "unique", "implements"}
)
# A text with more readings to compare than this is uncertain.
_MAX_FORKS = 8
# The callee shapes the locator reports: `cp.exec`, `exec`, `cp?.exec`, `(0, cp.exec)` or
# `require('child_process').exec`, with an optional call's `?.` after them.
_NAME = r"[A-Za-z_$][\w$]*"
_MEMBERS = rf"{_NAME}(?:\s*\??\.\s*{_NAME})*"
_SHAPES = (
    rf"(?:\(\s*0\s*,\s*{_MEMBERS}\s*\)"
    rf"|require\(\s*(?:'[^'\\\n]*'|\"[^\"\\\n]*\")\s*\)(?:\s*\.\s*{_NAME})+"
    rf"|{_MEMBERS})"
    r"(?:\s*\?\.)?"
)
# A callee as a whole (comments replaced by a space), and the callee of a call whose arguments
# cannot be split, followed by the argument list's opening parenthesis.
_CALLEE_SHAPE = re.compile(_SHAPES, re.ASCII)
_CALLEE = re.compile(rf"\s*(?P<callee>{_SHAPES})\s*\(")
# The `?.` of an optional call, left out when the sink kind is resolved.
_OPTIONAL_CALL = re.compile(r"\s*\?\.\s*\Z")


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
    # (position, position of the innermost enclosing opening bracket or -1, `<` or `>`) of each
    # `<` and `>` in code, except the `>` of `=>`: TypeScript reads some of them as the brackets
    # of type arguments (`new Map<string, number>()`), which this lexer does not pair.
    angles: tuple[tuple[int, int, str], ...] = ()
    # Whether a token was met whose reading may change the argument boundaries though the
    # brackets pair as read (a `<` that may open a JSX tag or a type): only the callee is used.
    # Readings are compared without it; a text is loose if any of its readings is.
    loose: bool = field(default=False, compare=False)


@dataclass(slots=True)
class _State:
    stack: list[tuple[str, int]]
    pairs: dict[int, int]
    commas: list[tuple[int, int]]
    comments: list[tuple[int, int]]
    slash: str  # how a `/` met now reads: _REGEX, _DIVISION or _EITHER
    last: str  # the last significant character in code, for property names after `.`
    angles: list[tuple[int, int, str]]
    loose: bool = False
    # Only with `_lex(..., heads=True)`: how a `/` after the `)` of each `(` reads, the last word
    # (`.` for a property name) and whether a `function` keyword waits for its parameter list.
    heads: dict[int, str] | None = None
    word: str = ""
    function: bool = False

    def copy(self, *, slash: str, last: str) -> _State:
        return _State(
            list(self.stack),
            dict(self.pairs),
            list(self.commas),
            list(self.comments),
            slash,
            last,
            list(self.angles),
            self.loose,
            None if self.heads is None else dict(self.heads),
            self.word,
            self.function,
        )

    def structure(self) -> _Structure:
        return _Structure(
            tuple(sorted(self.pairs.items())),
            tuple(self.commas),
            tuple(self.comments),
            tuple(self.angles),
            self.loose,
        )

    def owner(self) -> int:
        return self.stack[-1][1] if self.stack else -1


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
            while index < len(text) and _is_name_char(text[index]):
                index += 1
            return index
        index += 1
    return None


def _is_name_char(char: str) -> bool:
    # ASCII only: a non-ASCII character in code makes the reading uncertain (`_walk`).
    return char.isascii() and (char.isalnum() or char in "_$")


def _may_open_tag(text: str, index: int) -> bool:
    """Whether the code from `index` on (spaces and comments skipped) could continue a `<` into
    a JSX tag (`<p`, `<>`) or a TypeScript type (`<T>x`): a name character, `>`, or anything not
    ASCII."""
    size = len(text)
    while index < size:
        char = text[index]
        if char.isspace():
            index += 1
        elif text.startswith("//", index):
            while index < size and text[index] not in _LINE_TERMINATORS:
                index += 1
        elif text.startswith("/*", index):
            end = text.find("*/", index + 2)
            if end < 0:
                return True
            index = end + 2
        else:
            return not char.isascii() or char.isalpha() or char in "_$>"
    return True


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
        if not char.isascii():
            # A Unicode space or line terminator (NBSP, U+2028, a BOM) can end a word or a line
            # comment where this reader would not, and hide a keyword; other non-ASCII text in
            # code is not read either.
            raise _Uncertain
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
            if state.slash == _REGEX or (state.slash == _BOTH and regex_end is None):
                if regex_end is None:
                    raise _Uncertain
                state.slash, state.last = _DIVISION, "/"
                index = regex_end
                continue
            if state.slash in (_EITHER, _BOTH) and regex_end is not None:
                forks[0] += 1
                if forks[0] > _MAX_FORKS:
                    raise _Uncertain
                divided = _try_walk(text, index + 1, state.copy(slash=_REGEX, last="/"), forks)
                matched = _try_walk(text, regex_end, state.copy(slash=_DIVISION, last="/"), forks)
                if divided is None or matched is None or divided != matched:
                    raise _Uncertain
                return replace(divided, loose=divided.loose or matched.loose)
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
            if char == "(" and state.heads is not None:
                state.heads[index] = _after_parenthesis(state)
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
            if char == ")" and state.heads is not None:
                state.slash = state.heads.get(opened, _EITHER)
            else:
                state.slash = _DIVISION if char == "]" else _EITHER
            state.last = char
            index += 1
            continue
        if char == ",":
            state.commas.append((index, state.owner()))
            state.slash, state.last = _REGEX, char
            index += 1
            continue
        if char.isdigit() or (
            char == "." and index + 1 < size and text[index + 1].isdigit() and state.last != "."
        ):
            index += 1
            while index < size and (
                (text[index].isascii() and text[index].isalnum()) or text[index] in "_."
            ):
                index += 1
            state.slash, state.last = _DIVISION, "0"
            continue
        if char.isalpha() or char in "_$#":
            end = index + 1
            while end < size and _is_name_char(text[end]):
                end += 1
            word = text[index:end]
            if state.heads is not None:
                state.word = "." if state.last == "." else word
                state.function = state.function or (word == "function" and state.last != ".")
            if state.last == ".":
                state.slash = _DIVISION  # a property name
            elif state.last == "..." and (word in _REGEX_WORDS or word in _EITHER_WORDS):
                # A keyword after spread (`...await /re/`): before 15/12 read as a property name.
                state.slash = _EITHER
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
        if text.startswith("...", index):
            # Spread or rest: an operator, after which a word is not a property name.
            state.slash, state.last = _REGEX, "..."
            index += 3
            continue
        if char == "<" and state.slash == _REGEX:
            # A `<` where an operand is expected is not JavaScript: JSX (whose text is not
            # tokens) or a TypeScript type assertion or type parameter list.
            raise _Uncertain
        if char == "<" and state.slash in (_EITHER, _BOTH) and _may_open_tag(text, index + 1):
            # After `)`, `}`, `await`, `yield` or a comparison's `>`, an operand may be expected
            # too (`if (x) <p>a, b</p>`, `await <p>a, b</p>`, `y > <p>a, b</p>`): when what
            # follows could be a JSX tag or a TypeScript type, the boundaries are uncertain.
            # Read on as before (an operator), so that the callee is still found.
            state.loose = True
        if char == "<":
            state.angles.append((index, state.owner(), char))
        if (char == "!" and state.slash != _REGEX) or (char == ">" and text[index - 1] != "="):
            # A `!` after an operand is TypeScript's non-null assertion (`x! / 2` divides); a `>`
            # that is not part of `=>` may close TypeScript type arguments.
            if char == ">":
                state.angles.append((index, state.owner(), char))
            state.slash, state.last = _BOTH, char
            index += 1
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


def _after_parenthesis(state: _State) -> str:
    """How a `/` after the `)` of the `(` met now reads (`_lex(..., heads=True)` only).

    After a statement head (`if (x) /re/`), a regular expression. After a call's argument list
    (the `(` follows a name that is no keyword, or a property name) or a parenthesized expression
    where no TypeScript type can stand (after `(`, `,`, `[`, `{`, `;`, `}` or an arithmetic or
    unary operator), a division. Anything else keeps both readings: a `function`'s parameters
    and a parenthesized type (after `:`, `=`, `|`, `&`, `?`, `<`, `>`, `as`...), which a
    TypeScript parser may end a statement with, and `for await (`.
    """
    if state.function:
        state.function = False
        return _EITHER
    if state.last in ("(", ",", "[", "{", ";", "}", "+", "-", "*", "%", "!", "~", "^"):
        return _DIVISION
    if state.last != "a":
        return _EITHER
    if state.word in _HEAD_WORDS:
        return _REGEX
    if state.word == "." or state.word not in _NOT_CALLEES:
        return _DIVISION
    return _EITHER


def _try_walk(text: str, index: int, state: _State, forks: list[int]) -> _Structure | None:
    try:
        return _walk(text, index, state, forks)
    except _Uncertain:
        return None


def _lex(text: str, *, heads: bool = False) -> _Structure | None:
    """The structure of `text` when every reading of it gives the same one, else None.

    With `heads`, the `)` of a statement head or of a call's argument list settles the reading of
    a `/` after it (`_after_parenthesis`); used only to confirm v1's split.
    """
    state = _State(
        stack=[],
        pairs={},
        commas=[],
        comments=[],
        slash=_REGEX,
        last="",
        angles=[],
        heads={} if heads else None,
    )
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


def _comma_in_angles(cuts: list[int], angles: list[tuple[int, int, str]]) -> bool:
    """Whether an argument-list comma may lie inside TypeScript type arguments.

    `new Map<string, number>()` and `x as Record<string, number>` are one argument to a
    TypeScript parser, and so is `a < b, c > (d)` (a call with type arguments). Such a comma has a
    `<` before it that no `>` has closed yet (inside type arguments every `>` closes a `<`), and
    a `>` after it. Counted over the `<` and `>` of the argument list's own level (`angles`,
    the `>` of `=>` left out), never below zero; an over-approximation on purpose: comparisons
    such as `a < b, c > d` make the boundaries uncertain too.
    """
    events = sorted([(index, char) for index, _, char in angles] + [(cut, ",") for cut in cuts])
    closing = [index for index, char in events if char == ">"]
    depth = 0
    for index, char in events:
        if char == "<":
            depth += 1
        elif char == ">":
            depth = max(depth - 1, 0)
        elif depth and closing and closing[-1] > index:
            return True
    return False


@dataclass(frozen=True, slots=True)
class _Split:
    callee: str
    ranges: list[tuple[int, int]]
    pairs: dict[int, int]
    # Whether the callee is a locator shape; if not, the ranges are not used (only the callee,
    # so that a call kept before is not left out).
    shaped: bool
    # The argument list's `(`: v1's split is used only when it opens the same list.
    open_index: int
    # Whether the ranges are certain; if not, only the callee is used.
    certain: bool


def _split(call: str, *, heads: bool = False) -> _Split | None:
    """Callee and argument ranges of a call, read by `_lex`; None when anything is uncertain."""
    structure = _lex(call, heads=heads)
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
    certain = not structure.loose and not _comma_in_angles(
        cuts, [a for a in structure.angles if a[1] == open_index]
    )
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
    shaped = _is_locator_callee(call[:open_index])
    return _Split(
        callee=callee,
        ranges=ranges,
        pairs=pairs,
        shaped=shaped,
        open_index=open_index,
        certain=certain,
    )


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


def _has_html_like_comment(call: str) -> bool:
    """Whether a script could read part of `call` as an HTML-like comment (ECMAScript Annex B).

    `<!--` begins a line comment anywhere, and `-->` does at the start of a line (after spaces or
    block comments). Neither reader knows them. Over-approximated on purpose: any `<!--`, and any
    `-->` after a line break, even inside a literal.
    """
    if "<!--" in call:
        return True
    breaks = [found for found in (call.find(char) for char in _LINE_TERMINATORS) if found >= 0]
    return bool(breaks) and "-->" in call[min(breaks) :]


def _is_locator_callee(callee: str) -> bool:
    """Whether `callee`, its comments read by `_lex`, is a callee shape the locator reports."""
    structure = _lex(callee)
    if structure is None:
        return False
    pieces, index = [], 0
    for left, right in structure.comments:
        pieces += [callee[index:left], " "]
        index = right
    pieces.append(callee[index:])
    return _CALLEE_SHAPE.fullmatch("".join(pieces).strip()) is not None


def _unknown_callee(call: str) -> str | None:
    """The callee of a call whose arguments are uncertain: a locator shape at the start of the
    text, else v1's reading (whose last group may not be the real argument list).

    A call expression ends with its argument list: a text that does not end with `)` is none.
    """
    if not call.rstrip().endswith(")"):
        return None
    match = _CALLEE.match(call)
    if match:
        return match.group("callee").strip()
    parts = _call_parts(call, strict=False)
    return parts[0] if parts is not None else None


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
        split: _Split | None = None
        # An HTML-like comment: no split, not even v1's (module docstring).
        html_like = _has_html_like_comment(call)
        if not html_like:
            # The lexer decides every argument boundary: a call it cannot split with certainty,
            # or whose callee is not a locator shape, keeps its arguments unknown. v1's record
            # is used only where v1 splits at the same boundaries.
            split = _split(call)
            parts = _call_parts(call, strict=False)
            v1_shaped = (
                parts is not None
                and not _has_unsplittable_syntax(call)
                and _is_locator_callee(parts[0])
            )
            if parts is not None and v1_shaped:
                callee = parts[0]
            if split is not None and split.shaped and split.certain:
                if (
                    parts is not None
                    and v1_shaped
                    and parts[1] == split.open_index
                    and _argument_ranges(call, parts[1], parts[2]) == split.ranges
                ):
                    # v1 splits it at the same boundaries: read exactly as v1.
                    arguments = _arguments(source, call, start[2], parts[1], parts[2])
                if arguments is None:
                    callee = split.callee
                    arguments = _split_arguments(source, call, start[2], split)
            elif parts is not None and v1_shaped:
                # The lexer cannot settle the text. v1's split is used where a reading that also
                # knows which `)` ends a statement head or a call's arguments is certain and cuts
                # at the same places (`parseInt(x)/30` divides; `if (x) /re/` does not).
                second = _split(call, heads=True)
                if (
                    second is not None
                    and second.shaped
                    and second.certain
                    and second.open_index == parts[1]
                    and _argument_ranges(call, parts[1], parts[2]) == second.ranges
                ):
                    arguments = _arguments(source, call, start[2], parts[1], parts[2])
            elif callee is None and split is not None and split.shaped:
                callee = split.callee
        if callee is None:
            callee = _unknown_callee(call)
        if callee is None and html_like:
            split = _split(call)
        if callee is None and split is not None:
            # The lexer's callee, though not a locator shape: the call stays located.
            callee = split.callee
        if callee is None:
            # Not a call at all: left out, and the caller makes the run partial (as v1).
            unreadable.append((path, start[0]))
            continue
        record: SinkRecord = {
            "path": path,
            "span": _span(start, end),
            "callee": callee,
            "sink_kind": _canonical_kind(check_id, _OPTIONAL_CALL.sub("", callee), source),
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
