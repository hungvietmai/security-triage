# Scan profile `command-injection-v0.9` (experimental)

CWE-78, JavaScript/TypeScript and Python. Detection, the merge, the priority policy and the whole
adjudication (reason ledger, rules G1, G2, G3 and G8, partial runs per candidate) are those of
`command-injection-v0.7`, byte for byte: the Python configuration is the file of v0.7 plus one key, and
the JavaScript/TypeScript configuration is the file of `command-injection-v0.3`.

## What changes

One key at the top of the Python configuration:

```json
"review_scope": "review-scope-v1"
```

After adjudication, a Python unit that is **still in the review list** and lies in test code gets the
disposition `out_of_scope` (decision `S1_OUTSIDE_REVIEW_SCOPE`). Test code is what `review-scope-v1`
names (`backend/app/triage/review_scope.py`, frozen for the CWE-89 measurement of 2026-11-20): a
`test`, `tests` or `testing` folder, `test_*.py`, `*_test.py` and `conftest.py`.

- **Order: adjudication first, scope after** (`backend/app/triage/scoped_review.py`,
  `review-scope-after-adjudication-v1`). A unit an evidence rule filtered keeps its disposition and its
  record, in any file. "Filtered by evidence" therefore counts the same units as under v0.7.
- **What stays.** Units, their keys, alerts, priorities and adjudication records are those of v0.7. A
  unit out of scope keeps its reason ledger; it gains `review_scope` (the scope, its label and its
  pattern) and the reason says where it lies.
- **Where it shows.** The unit is stored, listed per file in the report (`out_of_scope_files`),
  exported in `/report.sarif` with `reviewScope` and a suppression, and counted apart everywhere
  (`out_of_scope`). It is neither in the review list nor in the filtered list.
- **What it is not.** The scope is a decision about which files a reviewer reads first, not evidence
  that an alert is false. A real vulnerability in test code is not in the review list under this
  profile; it is still in the scan.
- **Not covered.** JavaScript/TypeScript has no scope. Alerts of a run that failed before anything was
  assessed are held for review as before and are not scoped.

## Comparing with a tool run alone

A comparison of this profile's review list with a single tool's list must leave the same files out of
the tool's list. Otherwise the difference measures the path filter, not the pipeline.

## Basis

Development data only, recomputed from stored outputs of the three CWE-78 Python sets already used
(`artifacts/cwe78-heldout2/integration/agreement-tier-replay.json`): 156 of 693 review items lie in
test code (96 of 260, 5 of 236, 55 of 197); none of the 29 cases a tool reports leaves the review list;
of the 15 such items that carry a label, 14 are false positives, 1 is undetermined and none is a true
finding; 141 are unlabeled.

## Status

Not measured on independent data. Experimental: no scan mode uses it by default.
