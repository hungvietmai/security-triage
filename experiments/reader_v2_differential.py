"""Differential check of the JavaScript sink reader v2 against a real JavaScript parser.

Reader v2 (`backend/app/triage/sinks_javascript_v2.py`) splits a located call's text into callee
and arguments without a parser. This module asks the pinned `@babel/parser` (through
`experiments/locators/call-arguments-ast.cjs`) for the argument slots of the same text and
classifies v2's reading of it:

- `known_equal`: v2 returns known arguments, and every parser configuration that parses the text
  reads the same arguments (each v2 argument text equals the stripped text of the parser's slot);
- `known_different`: v2 returns known arguments and at least one configuration that parses the
  text reads other arguments, or reads no call at all (the defect class this check exists for);
- `unknown`: v2 keeps the call located with `arguments_unknown` (no argument can be used);
- `dropped`: v2 leaves the text out as unreadable;
- `parser_error`: no configuration parses the text (skipped, counted).

The configurations are `script` and `module` x no plugin, `jsx`, `typescript` and
`typescript`+`jsx`: the locator reports JavaScript and TypeScript files alike and the reader does
not know which one a text came from, so a known split must agree with every reading.

`generated_corpus` builds deterministic call texts from syntactic templates (strings, nested
templates, comments, regular expressions against division, TypeScript and JSX syntax, optional
calls, spread, functions and literals), each tagged with the feature class it exercises.

    PYTHONPATH=backend python -m experiments.reader_v2_differential \
        --reader backend/app/triage/sinks_javascript_v2.py --seed 20261215 --size 4000 \
        --output differential-generated.json

The inputs are synthetic and neutral; nothing is executed.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import random
import shutil
import subprocess
import sys
from collections import Counter
from collections.abc import Callable, Iterable
from pathlib import Path
from types import ModuleType
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
LOCATORS = ROOT / "experiments/locators"
PARSER_HELPER = LOCATORS / "call-arguments-ast.cjs"
RULE = "rules.sink-locator-v2-child-process-namespace"
CATEGORIES = ("known_equal", "known_different", "unknown", "dropped", "parser_error")


# ----------------------------------------------------------------------------- the parser side


def parser_available(node: str = "node") -> str | None:
    """None when the helper can run, else the reason it cannot (for a test skip)."""
    if shutil.which(node) is None:
        return f"{node} is not on PATH"
    if not (LOCATORS / "node_modules/@babel/parser/package.json").is_file():
        return "experiments/locators has no @babel/parser (run npm ci --ignore-scripts there)"
    return None


def parse_calls(texts: list[str], *, node: str = "node", timeout: float = 600) -> list[Any]:
    """One parser reading per text (a dict keyed by configuration), from one helper process."""
    completed = subprocess.run(
        [node, str(PARSER_HELPER)],
        input=json.dumps({"texts": texts}),
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=LOCATORS,
        timeout=timeout,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(f"parser helper failed: {completed.stderr[-2000:]}")
    output = json.loads(completed.stdout)
    results = output["results"]
    if len(results) != len(texts):
        raise RuntimeError("parser helper returned a different number of readings")
    return list(results)


# ----------------------------------------------------------------------------- the reader side


def load_reader(path: Path, name: str = "sinks_javascript_v2_under_test") -> ModuleType:
    """Reader v2 from a file (it imports reader v1 from `app.triage`, which must be importable)."""
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _point(text: str, offset: int) -> dict[str, int]:
    before = text[:offset]
    return {
        "line": before.count("\n") + 1,
        "col": len(before.rsplit("\n", 1)[-1]) + 1,
        "offset": len(before.encode("utf-8")),
    }


def reader_reading(text: str, read: Callable[[str, dict[str, str]], Any]) -> dict[str, Any]:
    """v2's reading of `text` as one located call (the whole text is the located span)."""
    payload = json.dumps(
        {
            "results": [
                {
                    "check_id": RULE,
                    "path": "index.js",
                    "start": _point(text, 0),
                    "end": _point(text, len(text)),
                }
            ]
        }
    )
    sinks, unreadable = read(payload, {"index.js": text})
    if not sinks:
        return {"status": "dropped"} if unreadable else {"status": "missing"}
    return record_reading(sinks[0])


def record_reading(record: Any) -> dict[str, Any]:
    if record.get("arguments_unknown"):
        return {"status": "unknown", "callee": record["callee"]}
    return {
        "status": "known",
        "callee": record["callee"],
        "args": [argument["text"] for argument in record["args"]],
    }


# ----------------------------------------------------------------------------- the comparison


def _callee_key(callee: str, comments: Iterable[str]) -> str:
    for comment in comments:
        callee = callee.replace(comment, " ")
    return "".join(callee.split())


def classify(reading: dict[str, Any], parses: dict[str, Any]) -> dict[str, Any]:
    """The category of v2's reading against every parser configuration that parses the text."""
    parsed = {name: value for name, value in parses.items() if "error" not in value}
    readings = {
        json.dumps(
            [value["callee"], [slot.strip() for slot in value["slots"]]] if value["call"] else None
        )
        for value in parsed.values()
    }
    verdict: dict[str, Any] = {
        "parsed_configs": len(parsed),
        "dialect_ambiguous": len(readings) > 1,
    }
    status = reading["status"]
    callee_differs = []
    for name, value in parsed.items():
        if value["call"] and "callee" in reading:
            if _callee_key(reading["callee"], value["comments"]) != _callee_key(
                value["callee"], ()
            ):
                callee_differs.append(name)
    verdict["callee_differs"] = callee_differs
    if not parsed:
        verdict["category"] = "parser_error"
        verdict["reader_status"] = status
        return verdict
    if status in ("dropped", "missing"):
        verdict["category"] = "dropped"
        return verdict
    if status == "unknown":
        verdict["category"] = "unknown"
        return verdict
    differing = [
        name
        for name, value in parsed.items()
        if not value["call"] or [slot.strip() for slot in value["slots"]] != reading["args"]
    ]
    verdict["category"] = "known_different" if differing else "known_equal"
    verdict["differing_configs"] = differing
    return verdict


def run_texts(
    texts: list[str],
    read: Callable[[str, dict[str, str]], Any],
    *,
    node: str = "node",
) -> list[dict[str, Any]]:
    parses = parse_calls(texts, node=node)
    rows = []
    for text, parse in zip(texts, parses, strict=True):
        reading = reader_reading(text, read)
        rows.append({"text": text, "reading": reading, "parses": parse, **classify(reading, parse)})
    return rows


# ----------------------------------------------------------------------------- generated corpus

NAMES = ["a", "b", "x", "y", "cmd", "opts", "$", "_a", "a$1", "self", "items"]
MEMBERS = ["a.b", "a.b.c", "a[0]", 'a["k"]', "a?.b", "a?.[k]", "this.x", "a.b[i].c"]
NUMBERS = ["1", "2.5", ".5", "0x1F", "1e3", "1_000", "10n", "0"]
STRING_PIECES = [
    "ab",
    " ",
    ",",
    ", ",
    "(",
    ")",
    "[",
    "]",
    "{",
    "}",
    "<",
    ">",
    "/",
    "*",
    "//",
    "/*",
    "*/",
    "'",
    '"',
    "`",
    "${",
    "$",
    "=>",
    "\\n",
    "\\\\",
    "-->",
    "x",
]
REGEX_PIECES = [
    "a",
    "\\/",
    "[/]",
    "[)(,]",
    "\\(",
    "\\)",
    ",",
    "'",
    '"',
    "`",
    "[\\]]",
    "\\d+",
    ".*",
    "(?:x)",
    "(a|b)",
    "[^,]",
    "\\s",
    "[*/]",
    "-",
]
REGEX_FLAGS = ["", "", "g", "gi", "u", "y", "s", "gm"]
COMMENT_PIECES = [
    *["c", " ", ")", "(", ",", "]", "[", "{", "}"],
    *["'", '"', "`", "/", "*", "${", "x, y"],
]
TYPES = [
    "string",
    "number[]",
    "Array<string>",
    "Record<string, number>",
    "{ a: string, b: number }",
    "[string, number]",
    "(a: string) => void",
    "'lit' | \"x\"",
    "`t${string}`",
    "typeof x",
    "keyof T",
    "Map<string, Array<number>>",
]
CALLEES = [
    "cp.exec",
    "exec",
    "cp.execFile",
    "cp.spawn",
    "child.spawnSync",
    "cp?.exec",
    "cp.exec?.",
    "(0, cp.exec)",
    "require('child_process').exec",
    'require("child_process").execSync',
    "cp /* c */ .exec",
    "cp\n  .exec",
    "cp . exec",
]
SEPARATORS = [", ", ",", ",\n  ", " /* c */, ", ", /* ) */ ", " // c ,)\n  , ", ",\n  // c\n  "]
# Feature classes; each generated text is tagged with the one it was built for.
CLASSES = (
    "strings",
    "templates",
    "comments",
    "regex_division",
    "typescript",
    "jsx",
    "calls_and_literals",
    "after_tokens",
    "parentheses",
    "combined",
)
# Tokens after which a reader must decide whether an operand or an operator follows.
PREFIXES = [
    "await ",
    "yield ",
    "y > ",
    "y >= ",
    "y < ",
    "y >> ",
    "!",
    "typeof ",
    "void ",
    "...",
    "a ? b : ",
    "c ? ",
    "x++ ",
    "x-- ",
    "f(x) ",
    "(a) ",
    "a[0] ",
    "of ",
    "y! ",
    "f<T>(x) ",
    "async ",
    "a.return ",
    "a?.case ",
]
OPERANDS = [
    "<p>a, b</p>",
    "<A>x, (y</A>",
    "<p>it's, '</p>",
    "<>a, b</>",
    "< p >a, b</ p >",
    "<A b={c} />",
    "/a, b/g",
    "/[,)]/",
    "<T>x",
    "<Map<string, number>>x",
    "`a, ${b}`",
    "'a, b'",
    "< 0",
    "< y, z > (w)",
    "/ 2, b",
    "/ /,/",
]
STATEMENT_HEADS = ["if (x) ", "while (x) ", "for (;;) ", "{ } ", "else ", "do ", "label: "]
# A `)` and then a `/`: statement heads, calls, parenthesized expressions and TypeScript's
# bodiless functions and parenthesized types (after which a statement may begin). `{E}` is an
# expression, `{R}` a regular expression holding a quote, a bracket or a comma.
PARENTHESES = [
    "() => {{ if ({E}) {R}.test(y); }}",
    "() => {{ while ({E}) {R}.test(y), z; }}",
    "() => {{ for (;;) {R}.test(y); }}",
    "() => {{ for (const k of {E}) {R}.test(k); }}",
    "function () {{ with ({E}) {R}.test(y); }}",
    "async () => {{ for await (const k of y) {R}.test(k); }}",
    "() => {{ do x(); while ({E}) {R}.test(y) }}",
    "f({E})/2, g({E})/3",
    "parseInt(a[3])/30 + {S}",
    "({E}) / 2 + {S}",
    "() => {{ return ({E}) / 2 }}",
    "typeof ({E}) / 2",
    "f?.({E}) / 2",
    "f<T>({E}) / 2",
    "new F({E}) / 2",
    "a.if({E}) / 2",
    "a?.for({E}) / 2",
    "!({E}) / 2",
    "-({E}) / 2",
    "[({E}) / 2, {S}]",
    "{{ k: ({E}) / 2, j: {S} }}",
    "f(a)(b) / 2",
    "a[0](b) / 2",
    "() => {{ function f(x: T)\n{R}.test(a) }}",
    "() => {{ let v: (T)\n{R}.test(a) }}",
    "() => {{ type A = (B)\n{R}.test(a) }}",
    "() => {{ let v: A | (B)\n{R}.test(a) }}",
    "() => {{ let v = a satisfies (T)\n{R}.test(b) }}",
    "() => {{ function f(x) {{}} {R}.test(y) }}",
]
QUOTED_REGEXES = ["/'/", '/"/', "/[(]/", "/)/", "/,/", "/[)'(]/", "/`/", "/\\//", "/a/"]


class _Generator:
    def __init__(self, rng: random.Random, feature: str) -> None:
        self.rng = rng
        self.feature = feature
        # Arrow functions built so far: an operand that is one gets parentheses.
        self.arrows: set[str] = set()

    def operand(self, depth: int, ctx: dict[str, bool]) -> str:
        text = self.expression(depth, ctx)
        return f"({text})" if text in self.arrows else text

    def pick(self, items: list[str]) -> str:
        return self.rng.choice(items)

    def chance(self, p: float) -> bool:
        return self.rng.random() < p

    # --- lexemes

    def string(self, quote: str | None = None) -> str:
        quote = quote or self.pick(["'", '"'])
        body = []
        for _ in range(self.rng.randint(0, 5)):
            piece = self.pick(STRING_PIECES)
            if piece == quote:
                piece = "\\" + quote
            body.append(piece)
        return quote + "".join(body) + quote

    def template_text(self) -> str:
        body = []
        for _ in range(self.rng.randint(0, 4)):
            piece = self.pick(STRING_PIECES)
            if piece == "`":
                piece = "\\`"
            elif piece == "${":
                piece = self.pick(["\\${", "$\\{"])
            body.append(piece)
        return "".join(body)

    def template(self, depth: int, ctx: dict[str, bool]) -> str:
        parts = ["`", self.template_text()]
        for _ in range(self.rng.randint(1, 3)):
            inner = self.operand(depth - 1, ctx) if depth > 0 else self.atom(ctx)
            if self.chance(0.4):
                # A string holding a backtick, a comma or a bracket inside a substitution.
                inner = f"{inner} + {self.pick(['`', ',', ')', '`,`', '`)'])!r}"
            if self.chance(0.3):
                inner = f"`{self.template_text()}${{{inner}}}{self.template_text()}`"
            parts += ["${", self.trivia(0.2), inner, self.trivia(0.2), "}", self.template_text()]
        parts.append("`")
        return "".join(parts)

    def regex(self) -> str:
        body = "".join(self.pick(REGEX_PIECES) for _ in range(self.rng.randint(1, 4)))
        flags = self.pick(REGEX_FLAGS)
        if "u" in flags:
            body = body.replace("\\/", "/").replace("[/]", "x")
            body = body.replace("/", "\\/")
        return f"/{body}/{flags}"

    def comment(self, line: bool | None = None) -> str:
        text = "".join(self.pick(COMMENT_PIECES) for _ in range(self.rng.randint(0, 4)))
        if line if line is not None else self.chance(0.4):
            return f"//{text}\n"
        return f"/*{text.replace('*/', '* /')}*/"

    def trivia(self, p: float = 0.25) -> str:
        if not self.chance(p):
            return ""
        return self.pick([" ", "\n  ", f" {self.comment(False)} ", f" {self.comment(True)}  "])

    # --- expressions

    def atom(self, ctx: dict[str, bool]) -> str:
        choices = ["name", "member", "number", "string", "regex", "template_plain", "literal"]
        kind = self.pick(choices)
        if kind == "name":
            return self.pick(NAMES)
        if kind == "member":
            return self.pick(MEMBERS)
        if kind == "number":
            return self.pick(NUMBERS)
        if kind == "string":
            return self.string()
        if kind == "regex":
            return self.regex()
        if kind == "template_plain":
            return f"`{self.template_text()}`"
        return self.pick(["true", "false", "null", "undefined", "this", "[]", "{}"])

    def expression(self, depth: int, ctx: dict[str, bool]) -> str:
        if depth <= 0:
            return self.atom(ctx)
        builders: list[Callable[[int, dict[str, bool]], str]] = [
            lambda d, c: self.atom(c),
            self.binary,
            self.division,
            self.call,
            self.function,
            self.object,
            self.array,
            self.template,
            self.unary,
            self.conditional,
        ]
        weights = [3, 2, 2, 2, 2, 1, 1, 1, 1, 1]
        if self.feature in ("typescript", "combined"):
            builders.append(self.typescript)
            weights.append(3 if self.feature == "typescript" else 1)
        if self.feature in ("jsx", "combined"):
            builders.append(self.jsx)
            weights.append(3 if self.feature == "jsx" else 1)
        builder = self.rng.choices(builders, weights)[0]
        return builder(depth, ctx)

    def binary(self, depth: int, ctx: dict[str, bool]) -> str:
        operator = self.pick(["+", "-", "*", "%", "&&", "||", "??", "==", "!==", "<", ">", "in"])
        left, right = self.operand(depth - 1, ctx), self.operand(depth - 1, ctx)
        return f"{left} {self.trivia()}{operator} {right}"

    def division(self, depth: int, ctx: dict[str, bool]) -> str:
        """A `/` after each kind of token: a division, or a regular expression where one starts."""
        left = self.pick(
            [
                self.pick(NAMES),
                self.pick(NUMBERS),
                f"({self.expression(depth - 1, ctx)})",
                f"f({self.expression(depth - 1, ctx)})",
                "a[0]",
                "a++",
                "b--",
                self.string(),
                f"`{self.template_text()}`",
                self.regex(),
                "this",
                "of",
                "async",
                "let",
                "get",
                "({ a: 1 })",
            ]
        )
        right = self.operand(depth - 1, ctx)
        return f"{left}{self.trivia()} / {self.trivia()}{right}"

    def unary(self, depth: int, ctx: dict[str, bool]) -> str:
        operators = ["!", "-", "+", "~", "typeof ", "void ", "new ", "++", "--"]
        if ctx.get("async"):
            operators.append("await ")
        if ctx.get("generator"):
            operators.append("yield ")
        operator = self.pick(operators)
        if operator in ("++", "--"):
            return operator + self.pick(NAMES)
        if operator == "new ":
            return f"new {self.pick(['C', 'a.B'])}({self.expression(depth - 1, ctx)})"
        operand = self.pick([self.regex(), self.operand(depth - 1, ctx)])
        return f"{operator}{operand}"

    def conditional(self, depth: int, ctx: dict[str, bool]) -> str:
        parts = [self.operand(depth - 1, ctx) for _ in range(3)]
        return f"{parts[0]} ? {parts[1]} : {parts[2]}"

    def call(self, depth: int, ctx: dict[str, bool]) -> str:
        callee = self.pick(["f", "a.b", "a?.b", "f?.", "a.b[c]", "g(x)"])
        args = [self.argument(depth - 1, ctx) for _ in range(self.rng.randint(0, 3))]
        return f"{callee}({', '.join(args)})"

    def argument(self, depth: int, ctx: dict[str, bool]) -> str:
        if self.chance(0.1):
            return "..." + self.pick([self.pick(NAMES), f"[{self.expression(depth, ctx)}]"])
        return self.expression(depth, ctx)

    def object(self, depth: int, ctx: dict[str, bool]) -> str:
        entries = []
        for _ in range(self.rng.randint(0, 3)):
            value = self.expression(depth - 1, ctx)
            entries.append(
                self.pick(
                    [
                        f"k: {value}",
                        f"{self.string()}: {value}",
                        f"[{self.pick(NAMES)}]: {value}",
                        f"...{self.pick(NAMES)}",
                        f"m() {{ {self.statement(depth - 1, {})} }}",
                        f"get g() {{ return {value} }}",
                        "shell: true",
                    ]
                )
            )
        return "{ " + ", ".join(entries) + " }"

    def array(self, depth: int, ctx: dict[str, bool]) -> str:
        items = [self.argument(depth - 1, ctx) for _ in range(self.rng.randint(0, 3))]
        if items and self.chance(0.1):
            items.insert(1, "")
        return "[" + ", ".join(items) + "]"

    def function(self, depth: int, ctx: dict[str, bool]) -> str:
        is_async = self.chance(0.3)
        inner = {"async": is_async, "function": True}
        params = self.pick(["", "e", "e, out", "{ a, b }", "[x, y]", "...rest", "a = 1"])
        if self.chance(0.4):
            body = self.expression(depth - 1, inner)
            if body.lstrip().startswith("{"):
                body = f"({body})"
            prefix = "async " if is_async else ""
            arrow = f"{prefix}({params}) => {body}"
            self.arrows.add(arrow)
            return arrow
        count = self.rng.randint(1, 3)
        statements = " ".join(self.statement(depth - 1, inner) for _ in range(count))
        if self.chance(0.5):
            prefix = "async " if is_async else ""
            arrow = f"{prefix}({params}) => {{ {statements} }}"
            self.arrows.add(arrow)
            return arrow
        if self.chance(0.2) and not is_async:
            inner = {"generator": True, "function": True}
            statements = " ".join(self.statement(depth - 1, inner) for _ in range(2))
            return f"function* ({params}) {{ {statements} }}"
        prefix = "async " if is_async else ""
        return f"{prefix}function ({params}) {{ {statements} }}"

    def statement(self, depth: int, ctx: dict[str, bool]) -> str:
        expression = self.expression(max(depth, 0), ctx)
        choices = [
            f"{expression};",
            f"if ({self.pick(NAMES)}) {self.regex()}.test({self.pick(NAMES)});",
            f"if ({self.pick(NAMES)}) {{ {self.pick(NAMES)}() }} {self.regex()}.test(y);",
            f"x = {self.pick(NAMES)}\n{self.regex()}.test(y);",
            f"{self.pick(NAMES)}\n++{self.pick(NAMES)};",
            f"while ({self.pick(NAMES)}) break;",
            f"for (const k of {expression}) {{ {self.pick(NAMES)}(k) }}",
            f"switch (x) {{ case 1: {self.regex()}.test(y); break; default: }}",
            f"try {{ {expression}; }} catch (err) {{ {self.pick(NAMES)}(err) }}",
            f"do {{ x++ }} while (x < 3) {self.regex()}.test(y);",
            "label: for (;;) { break label; }",
            f"let v = {expression};",
            f"{self.comment(True)}",
            f"{self.comment(False)}",
            f"class K extends B {{ m() {{ return {self.regex()} }} }}",
            f"throw new Error({self.string()});",
            "{ } " + self.regex() + ".test(y);",
        ]
        if ctx.get("function"):
            choices += [
                f"return {expression};",
                f"return {self.regex()};",
                f"return\n{self.regex()}.test(y);",
            ]
        if self.feature in ("jsx", "combined"):
            choices += [
                f"if (x) {self.jsx(depth, ctx)};",
                f"{{ }} {self.jsx(depth, ctx)};",
            ]
        return self.pick(choices)

    def typescript(self, depth: int, ctx: dict[str, bool]) -> str:
        expression = self.expression(depth - 1, ctx)
        type_ = self.pick(TYPES)
        return self.pick(
            [
                f"{self.pick(NAMES)} as {type_}",
                f"<{type_}>{self.pick(NAMES)}",
                f"{self.pick(NAMES)}!",
                f"{self.pick(NAMES)}! / 2",
                f"{self.pick(NAMES)} satisfies {type_}",
                f"f<{type_}>({expression})",
                f"f<{type_}, number>({expression})",
                f"new Map<string, {type_}>()",
                f"(x: number, y?: {type_}): void => {{ {self.statement(depth - 1, {})} }}",
                "<T,>(x: T) => x",
                f"a < b, c > ({expression})",
                f"a < b, c > {self.pick(NAMES)}",
                f"{self.pick(NAMES)} as unknown as {type_}[]",
                f"f<A>(x) / {self.pick(NAMES)}",
                "x as Array<string> / 2",
                "function <T>(x: T): T { return x }",
                f"f<{type_}>`{self.template_text()}`",
            ]
        )

    def jsx(self, depth: int, ctx: dict[str, bool]) -> str:
        text = "".join(
            self.pick(["x", ", ", "(", ")", "'", "it's", "/", "a, b", " ", "-->", "[", "]"])
            for _ in range(self.rng.randint(0, 4))
        )
        child = self.expression(depth - 1, ctx)
        return self.pick(
            [
                f"<p>{text}</p>",
                f"<p>{text}{{{child}}}</p>",
                f"<A b={{{child}}} c=\"s, t\" d='u' />",
                f"<>{{{child}}}{text}</>",
                f"<a.b>{text}</a.b>",
                "<div>{/* ) , */}</div>",
                f"() => <p>{text}</p>",
                f"c ? <p>{text}</p> : null",
                f"x && <A>{text}</A>",
            ]
        )

    # --- calls

    def call_text(self) -> str:
        ctx = {"async": self.chance(0.3), "generator": self.chance(0.1)}
        callee = self.pick(CALLEES) if self.chance(0.7) else self.pick(CALLEES[:4])
        count = self.rng.choice([0, 1, 1, 2, 2, 2, 3, 3, 4])
        depth = self.rng.choice([1, 2, 2, 3])
        args = [self.feature_argument(depth, ctx) for _ in range(count)]
        text = callee + "(" + self.trivia(0.2)
        for index, argument in enumerate(args):
            if index:
                text += self.pick(SEPARATORS) if self.chance(0.5) else ", "
            text += argument
        if args and self.chance(0.15):
            text += "," + self.pick(["", " ", " /* c */", "\n  // c\n  "])
        if not args and self.chance(0.2):
            text += self.pick(["/* c */", " // c\n", "/* ) */"])
        return text + self.trivia(0.2) + ")"

    def feature_argument(self, depth: int, ctx: dict[str, bool]) -> str:
        feature = self.feature
        if feature == "strings":
            pieces = [self.string(), self.string(), self.pick(NAMES)]
            return " + ".join(self.rng.sample(pieces, self.rng.randint(1, 3)))
        if feature == "templates":
            return self.template(depth, ctx)
        if feature == "comments":
            return f"{self.trivia(0.6)}{self.expression(depth, ctx)}{self.trivia(0.6)}"
        if feature == "regex_division":
            return self.pick([self.division(depth, ctx), self.regex(), self.function(depth, ctx)])
        if feature == "typescript":
            return self.typescript(depth, ctx)
        if feature == "jsx":
            return self.pick([self.jsx(depth, ctx), self.function(depth, ctx)])
        if feature == "after_tokens":
            operand = self.pick(OPERANDS)
            if self.chance(0.3):
                head = self.pick(STATEMENT_HEADS)
                if head == "else ":
                    head = "if (y) z(); else "
                statement = f"{head}{operand};" + (" while (x);" if head == "do " else "")
                return f"() => {{ {statement} }}"
            return f"{self.pick(PREFIXES)}{self.trivia(0.2)}{operand}"
        if feature == "parentheses":
            template = self.pick(PARENTHESES)
            return template.format(
                E=self.pick([self.pick(NAMES), self.pick(MEMBERS), self.string()]),
                R=self.pick(QUOTED_REGEXES),
                S=self.string(),
            )
        if feature == "calls_and_literals":
            return self.pick(
                [
                    self.argument(depth, ctx),
                    self.object(depth, ctx),
                    self.array(depth, ctx),
                    self.function(depth, ctx),
                    self.call(depth, ctx),
                ]
            )
        return self.argument(depth, ctx)


def generated_corpus(seed: int, size: int) -> list[tuple[str, str]]:
    """(feature class, call text) pairs, deterministic for a seed; texts are unique."""
    rng = random.Random(seed)
    seen: set[str] = set()
    corpus: list[tuple[str, str]] = []
    attempts = 0
    while len(corpus) < size and attempts < size * 20:
        attempts += 1
        feature = CLASSES[len(corpus) % len(CLASSES)]
        text = _Generator(rng, feature).call_text()
        if text in seen:
            continue
        seen.add(text)
        corpus.append((feature, text))
    return corpus


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    counts = Counter(row["category"] for row in rows)
    by_feature: dict[str, Counter[str]] = {}
    for row in rows:
        by_feature.setdefault(row.get("feature", "-"), Counter())[row["category"]] += 1
    return {
        "texts": len(rows),
        "counts": {category: counts.get(category, 0) for category in CATEGORIES},
        "dialect_ambiguous": sum(1 for row in rows if row["dialect_ambiguous"]),
        "known_with_callee_differing": sum(
            1 for row in rows if row["category"].startswith("known") and row["callee_differs"]
        ),
        "unknown_with_callee_differing": sum(
            1 for row in rows if row["category"] == "unknown" and row["callee_differs"]
        ),
        "by_feature": {
            name: {category: counter.get(category, 0) for category in CATEGORIES}
            for name, counter in sorted(by_feature.items())
        },
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reader", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=20261215)
    parser.add_argument("--size", type=int, default=4000)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--node", default="node")
    options = parser.parse_args(argv)
    module = load_reader(options.reader)
    corpus = generated_corpus(options.seed, options.size)
    rows = run_texts([text for _, text in corpus], module.read_javascript_sink_output_v2)
    for (feature, _), row in zip(corpus, rows, strict=True):
        row["feature"] = feature
    reader_bytes = options.reader.read_bytes().replace(b"\r\n", b"\n")
    document = {
        "reader": str(options.reader),
        "reader_sha256": hashlib.sha256(reader_bytes).hexdigest(),
        "parser_helper_sha256": hashlib.sha256(PARSER_HELPER.read_bytes()).hexdigest(),
        "seed": options.seed,
        "size": options.size,
        "summary": summarize(rows),
        "known_different": [row for row in rows if row["category"] == "known_different"],
        "callee_differs": [
            {key: row[key] for key in ("text", "reading", "category", "callee_differs")}
            for row in rows
            if row["callee_differs"]
        ],
    }
    options.output.parent.mkdir(parents=True, exist_ok=True)
    options.output.write_text(
        json.dumps(document, indent=1, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(json.dumps(document["summary"], indent=1))


if __name__ == "__main__":
    main()
