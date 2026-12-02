# Member profile `command-injection-py-min-v0.1`

Status: candidate member of the composite `minimal-v0.1` (owner's decision of 2026-12-01).
No held-out measurement is claimed for it.

It is `command-injection-py-v0.3` with two things removed from the configuration the scanners
and the adjudication run from, and nothing added:

- `adjudication.codeql_evidence` — the CodeQL safety-evidence pass and with it rule G1;
- `adjudication.semgrep_evidence.baseline_rule`, `evidence_rule`, `dead_code_rule` — the
  dead-branch evidence and with it rule G3.

Unchanged: Bandit, the seven Semgrep rules, the two CodeQL standard queries and the wrapper
query (pack `command-injection-wrapper-py-v0.1`), the call locator `python-sinks-v3`, the
argument-list evidence of rules G2 and G8 (`st-argv-element`, `st-argv-constant-element`), the
per-reason ledger, the per-candidate rule for partial runs, the review scope
`review-scope-v1` and the two lists `evidence-list-py-v2`.

On the stored development runs of `command-injection-py-v0.3` rules G1 and G3 decided no unit,
so switching them off changes no stored decision; that is a statement about those runs only.

Alone, this member still lets rules G2 and G8 filter. In the composite `minimal-v0.1` their
proposals are reviewed by the shared safety policy in the cautious mode; use the member through
that composite.
