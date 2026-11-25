# CWE-22 strict prefix variant of `js/path-injection`, CodeQL js-0.1 (experimental, not in any profile)

The arm X of the CWE-22 test set (`artifacts/cwe22-completion/heldout/PROTOCOL-HELDOUT.md` section 6). It runs only
through `artifacts/cwe22-completion/heldout/x_runner.py`, on the database the runner creates exactly as the worker does;
no scan profile uses it.

| Query | ID | Reports |
|---|---|---|
| `queries/strict_prefix_path.ql` | `st/cwe-22-js/path-injection-strict-prefix` | `js/path-injection` (javascript-queries 2.4.6, `javascript-all` 2.10.2), with the same sources, sinks and flow steps, except that a prefix check (`StartsWithDirSanitizer`) contains a path only when the directory it compares with provably ends with a separator |

## Why

The development-data survey (`artifacts/cwe22-detection/dev-misses/REPORT.md`, section 4) found the library's
`StartsWithDirSanitizer` to be the first blocking cause of a known path traversal in 3 independent code bases (actual,
glance, psitransfer) and on the flow in 4 more. `x.startsWith(root)` also admits a sibling directory whose name begins
with the root's name (`/srv/files-other` for `/srv/files`); the fixes of 5 of those 7 code bases rewrote exactly that
check, with `path.relative` or `+ path.sep`.

## What counts as separator-terminated

- a string value ending with `/` or `\`;
- `d + path.sep` (any `.sep` property), `d + '/'`, `d + '\\'`;
- a template literal whose last element ends with `/`;
- `path.join(...)` or `path.normalize(...)` whose last argument is one of these, or is `path.sep`;
- a local value, or a variable whose every assignment, is one of these.

Every other barrier guard of the library is kept unchanged (`StrictGuard` restricts only `StartsWithDirSanitizer`).

## Checks

- `tests/check.py` (in the worker image): on `tests/app.js`, the standard query reports `/none` only, the variant
  `/no-sep` and `/none`; the variant stays silent on `+ path.sep`, `+ '/'`, a variable holding `root + path.sep`, a
  constant ending with `/`, and a `path.relative` check.
- Go/no-go spike on development data: `artifacts/cwe22-detection/strict-prefix-spike/RESULT.md`. On psitransfer, before
  the fix it reports `lib/endpoints.js:370` behind the separator-less check; after the fix it reports nothing.

`qlpack.yml` and `codeql-pack.lock.yml` are those of `path-traversal-evidence-js-v0.1` (same dependency).
