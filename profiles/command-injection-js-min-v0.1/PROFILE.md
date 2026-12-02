# Member profile `command-injection-js-min-v0.1`

Status: candidate member of the composite `minimal-v0.1` (owner's decision of 2026-12-01).
No held-out measurement is claimed for it.

It is `command-injection-js-v0.2` with `adjudication.semgrep_evidence` removed: the Semgrep
evidence pass that served only rule G4 does not run and no rule of this member filters.
(The proof of rule G4 stores no command, so its decisions could not be traced to evidence.)

Unchanged: the ESLint security plugin, the eight Semgrep rules, the two CodeQL standard
queries and the MCP query, the call locator, the review scope `review-scope-v1` and the two
lists `evidence-list-v2`.
