# parser-differential-js-v0.1

CodeQL queries for CWE-1471 (insufficiently controlled parser differential) on JavaScript/TypeScript.
They find two steps of one package that decide on the same request `Content-Type` value: a *gate*,
which validates or checks the request only for media types it recognises, and a *reader*, which reads
the body when it recognises the value. The scan worker runs `queries/interpretation_pairs.ql` as the
detection query of the experimental member `parser-differential-js-v0.1` (profile `multi-cwe-v0.10`);
filter rule G7 (`backend/app/triage/parser_differential.py`) then evaluates both decisions on probe
values. The query alone only says that two steps interpret the same input.

| Query | ID | Role |
|---|---|---|
| `queries/interpretation_pairs.ql` | `st/cwe-1471-js/interpretation-pair` | One result per gate, at its condition. The message describes the gate's condition and every reader of the same package that names a media type the gate names. |
| `queries/media_type_decisions.ql` | `st/cwe-1471-js/media-type-decision` | Diagnostic: every decision the library recognises, with its role. Not run by the worker. |

## What the library recognises (`MediaTypeDecision.qll`)

- **The input:** a read of the request's `Content-Type`: `x.header(name)`, `headers.get(name)` or
  `headers[name]` with the name `content-type` in any case, not on a response (`res`, `response`,
  `new Response`).
- **A decision:** an `if` whose condition tests that value, directly or through a variable assigned once,
  with `RegExp.test`, `String.match`, `===`/`!==` against a string, `startsWith`, `endsWith`,
  `includes`, `indexOf(...) === 0`/`!== -1`, or the value itself (present or not), combined with `&&`,
  `||` and `!`. The tested value may go through `split` (string or regular expression), `[n]`, `trim`,
  `trimStart`, `trimEnd`, `toLowerCase`, `toUpperCase`, `slice`/`substring` with constant bounds, and
  `|| "default"`. Anything else in the condition is written `(other)`; an unmodelled test of the header
  is `(unknown)`.
- **Roles:**
  - *skip-gate*: the then-branch only leaves the step (`break`, `continue`, a bare return or
    `return next()`), a body read follows, and a later call hands an argument to a parameter of an
    enclosing function (the validation callback);
  - *reject-gate*: the then-branch throws or returns a value, and does not read the body;
  - *reader*: the then-branch reads the body (`formData`, `arrayBuffer`, `json`, `text`, `blob`,
    `parseBody`, or a function of the database that does, at any depth).
- **A pair:** a gate and a reader in the same package (the same nearest `package.json`), neither in a test,
  spec, fixture or benchmark file, that name the same media type (`application/…`, `multipart/…`,
  `text/…` in a string or in the regular expression's source).

## Limits

- Decisions are `if` statements; a media type used as a key (`schemas[mediaType]`), a `switch`, a
  conditional expression or a decision in a called helper is not recognised.
- A media type the gate only matches through a pattern (`application\/([a-z-\.]+\+)?json`) is not
  named, so that gate is paired with no reader.
- Roles come from the shape of the branches, not from what the callback or the thrown error means.
- The cross-check models a subset of JavaScript regular expressions (flag `i` only; no named groups,
  lookbehind, backreferences or property escapes) and of string operations; anything else is
  undetermined and the unit is kept.

## Tests

`tests/check.py` builds one database per suite in the worker image and compares the pairs and roles the
queries report with the marks in the files (the files are only extracted, never run).
