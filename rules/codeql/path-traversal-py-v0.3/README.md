# path-traversal-py-v0.3

CodeQL pack of the experimental CWE-22 Python member `path-traversal-v0.7` (composite `multi-cwe-v0.30`;
design [`docs/plans/pipeline-py.md`](../../../docs/plans/pipeline-py.md), stage 2a). It adds no query of its
own: every file is a byte copy.

| File | ID | What it is |
|---|---|---|
| `queries/cwe22_none.ql` | `st/cwe-22/none` | Byte copy of `rules/codeql/path-traversal-v0.2/queries/cwe22_none.ql` (SHA-256 `f78591a1…`): the default CodeQL path-injection query. Its alerts are the member's CodeQL path alerts. |
| `queries/cwe22_all.ql` | `st/cwe-22/all` | Byte copy of `…/cwe22_all.ql` (SHA-256 `28ca7100…`): the same query with every v0.2 safety-evidence barrier and sink exclusion. Its results are always a subset of the baseline's and are evidence, not alerts of their own. |
| `queries/TarSlip.ql` | `py/tarslip` | Byte copy of `codeql/python-queries` 1.8.11 `Security/CWE-022/TarSlip.ql` (SHA-256 `77463144…`, the hash `path-traversal-v0.6` pins for the installed pack). |
| `SafetyEvidence.qll` | | Byte copy of `rules/codeql/path-traversal-v0.2/SafetyEvidence.qll` (SHA-256 `8c7a6f77…`). |
| `codeql-pack.lock.yml` | | Byte copy of the v0.2 pack's lock file. |

`qlpack.yml` names the pack `security-triage/python-path-traversal-barriers` 0.3.0 and depends on
`codeql/python-all` 7.2.6, the version of the pinned bundle.

Why a pack of copies: the member runs the baseline query, the evidence query and the tar-slip query in one
CodeQL pass on the shared database. A separate evidence pass of the size `path-traversal-v0.5` gives these
two queries does not fit under the scan task's soft time limit.

Checked in the worker image on synthetic files (`artifacts/py-families/stage2a/a9/`, 2026-11-27, offline):
the pack compiles; `st/cwe-22/none` reports the 32 sink regions the standard `py/path-injection` reported on
the same files, and the copy of `TarSlip.ql` reports the standard query's 2 results. Nothing here was run on
real code for this pack.

Do not edit these files. A new evidence version needs a new pack directory and profile.
