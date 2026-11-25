# Scan profile `command-injection-v0.10` (experimental)

CWE-78, JavaScript/TypeScript and Python. Everything is that of `command-injection-v0.8`, byte for
byte: detection, the merge, the priority policy, the reason ledger and rules G1, G2, G3, G8 and G9
(the constant-origin proof confirmed by Joern v4.0.690, optional in the worker image). The Python
configuration is the file of v0.8 plus one key; the JavaScript/TypeScript configuration is the file of
`command-injection-v0.3`.

## What changes

One key at the top of the Python configuration, the same as in `command-injection-v0.9`:

```json
"review_scope": "review-scope-v1"
```

After adjudication, a Python unit that is still in the review list and lies in test code (a `test`,
`tests` or `testing` folder, `test_*.py`, `*_test.py`, `conftest.py`) gets the disposition
`out_of_scope` (decision `S1_OUTSIDE_REVIEW_SCOPE`). A unit an evidence rule filtered, G9 included,
keeps its disposition and its record. Units, keys, alerts, priorities and adjudication records are
those of v0.8. See [`command-injection-v0.9`](../command-injection-v0.9/PROFILE.md) for what the scope
is, where it shows and how to compare with a tool run alone.

On a worker built without Joern, rule G9 filters nothing (as in v0.8); the scope does not depend on
Joern.

## Status

Not measured on independent data. Experimental: no scan mode uses it by default.
