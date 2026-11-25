# Scan profile `command-injection-v0.8` (experimental)

CWE-78, JavaScript/TypeScript and Python. Detection, the merge, the priority policy and rules G1, G2,
G3 and G8 are those of `command-injection-v0.7`, byte for byte: the same Semgrep rules, CodeQL
queries, Bandit tests, sink locators, rule claims, policy and evidence rules. Only the Python
adjudication block differs; the JavaScript/TypeScript configuration is the file of
`command-injection-v0.3`.

## What changes

One key in the Python `adjudication` block:

```json
"constant_origin": {
  "proof": "const-origin-v1",
  "second_source": {
    "tool": "joern",
    "version": "v4.0.690",
    "script": {"path": "rules/joern/const-origin-v0.1/confirm.sc", "sha256": "..."},
    "timeout_seconds": 600
  }
}
```

It turns on **rule G9** (`G9_CONSTANT_ORIGIN`, decisions `adjudicate-v0.8-constant-origin`) in the
per-reason ledger:

1. **The project's proof** (`backend/app/triage/const_origin.py`, `const-origin-v1`). The command of
   a located process call is built from constants only: a literal of any content; `+`, `%`, an
   f-string, `str.format` or `str.join` over constants; `shlex.split` of a constant; a conditional of
   two constants; a list or tuple of constants; `sys.executable`; or a name bound exactly once, by one
   plain assignment, to such a value, in a function around the call or at module level. A parameter,
   a name bound more than once, a `global` or `nonlocal` name, an attribute, a call result, a list
   read anywhere else, and any keyword outside rule G8's allow-list keep the call unproven.
2. **The second source** (`backend/app/scanners/joern.py`, step `joern-confirm`). After the merge,
   the calls the proof holds for are given to Joern, which builds its own code property graph of the
   source and runs the pinned script `rules/joern/const-origin-v0.1/confirm.sc`. The script shares no
   code with the proof; it repeats the structural rules on Joern's parser and adds a data-flow check
   that no parameter of the surrounding functions reaches the command.
3. **The decision.** A pattern reason at the call is refuted by G9 only when the proof holds and
   Joern confirmed the same call. Bandit B607 (program found through the search path) is refuted
   under assumption A1 and recorded as such; B609 (wildcard) is never refuted; a flow claim that is
   not refuted contradicts the proof and keeps the candidate. A candidate is filtered only when every
   reason is refuted, as in `v0.7`.

## What keeps a candidate

| Situation | Ledger |
|---|---|
| The proof does not hold | `open`, `examined.constant_origin` says why |
| Joern does not confirm the call | `open`, `constant_origin_not_confirmed_by_second_source` |
| The file's path is the end of another file's path (the script finds files by name suffix) | Joern is not asked; `open`, `constant_origin_not_confirmed_by_second_source` |
| The Joern step failed, timed out, or Joern is not in the image | `not_checked`, `evidence_step_failed` |
| The file was not analysed by every tool in a partial run | `not_checked`, as in `v0.6` |

The worker image holds Joern only when it is built with it (`backend/Dockerfile.worker`,
`tools/joern/`). Without Joern the step fails and G9 filters nothing; G2 and G8 act as in `v0.7`.
When the worker starts, an installed Joern must be the version this profile names. On a partial run
G9 follows the scope of `v0.6`, as G2 and G8 do: a candidate in a file some tool did not analyse is
kept, and when the skipped files are not known every candidate is kept.

## Assumption

A1, as for G2 and G8: the runtime, the executable search path and the environment are trusted. Most
constant commands name a program found through `PATH`, so most G9 decisions carry
`assumptions: ["A1"]`.

## Measured

Development data only (`artifacts/cwe78-const-proof/`, plan `docs/plans/pipeline-v2.md`):

- 11 stored NVD snapshots (271 candidates): G9 would filter 59, 30 of them beyond the 34 that `v0.7`
  filtered; none of 31 true or advisory-site candidates is proven.
- 14 stored snapshots the proof was not written from (265 candidates): G9 would filter 32, 27 of them
  beyond the 5 that `v0.5` filtered; none of 17 advisory-site candidates is proven.
- The 61 newly filtered candidates without a stored label were labeled false positives by two
  independent AI labellers on blind packets.

Both sets had been used before, so these are not held-out results. No measurement on independent
data has been made yet.

## Time

Two Joern steps (graph build and script), each limited to 600 s; measured at most 30 s and 7 s per
snapshot on the stored sets.
