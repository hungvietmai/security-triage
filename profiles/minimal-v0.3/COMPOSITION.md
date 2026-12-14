# Composite profile `minimal-v0.3`

Status: `minimal-v0.2` with its JavaScript/TypeScript command-injection member replaced (CF-10,
2026-12-14). `minimal-v0.2` is unchanged. It is a trial candidate, not an accepted architecture;
no held-out measurement is claimed for it.

Composition `family-composition-v0.3`: one member per analysis family and language, each
language with its own member that runs the scanners.

| Family | Language | Member | List rule |
|---|---|---|---|
| command injection | Python | `command-injection-py-min-v0.2` | two lists, `evidence-list-py-v2` |
| command injection | JavaScript/TypeScript | `command-injection-js-min-v0.2` | two lists, `evidence-list-v2` |
| path traversal | Python | `path-traversal-v0.5` | one list |
| path traversal | JavaScript/TypeScript | `path-traversal-js-v0.4` | one list |
| SQL injection | Python | `sql-injection-v0.10` | the list rooted in the base tool, `bandit-base-list-v1` |
| SQL injection | JavaScript/TypeScript | `sql-injection-v0.4` | one list |
| cross-site scripting | JavaScript/TypeScript | `cross-site-scripting-v0.1` | one list |
| SSRF | Python, JavaScript/TypeScript | `ssrf-v0.1` | one list |

`safety_policy` (`shared-safety-v1`, mode `cautious`) and the evidence dossiers are those of
`minimal-v0.2`.

## What changed against `minimal-v0.2`

Only the JavaScript/TypeScript command-injection member: `command-injection-js-min-v0.2` reads the
sink locator's output with reader v2 (`javascript-sinks-v2`). A located call whose argument list
holds a comment, a string or a regular expression with a bracket is no longer left out: it stays
located (with its arguments, or with `arguments_unknown` where the reading is uncertain), its
alerts merge into the call's unit, and the member's run is not made partial by it.

A complete run changes where units are listed, never whether they are filtered: `evidence-list-v2`
applies its corroboration condition (two tools, or a non-audit flow claim) to P1/P2 units only on
a complete run, so a single-tool P1/P2 unit of the same snapshot that sat on the review list only
because the run was partial goes to the reference list. No rule of this member can filter
(`profile.py` refuses reader v2 with any adjudication key). Rule G6 of `path-traversal-js-v0.4`
reads only its own member's run and evidence, so it decides as under `minimal-v0.2`.

A state of evidence is not a verdict on the code. A list is a reading order and is never
counted as a reduction of false alerts.
