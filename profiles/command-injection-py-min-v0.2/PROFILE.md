# Member profile `command-injection-py-min-v0.2`

Status: member of the composite `minimal-v0.2` (coordinator's decision of 2026-12-02, reversible).
No held-out measurement is claimed for it.

It is `command-injection-py-min-v0.1` with `adjudication.semgrep_evidence` removed: the Semgrep pass that gives
rule G8 its second source does not run, so rule G8 cannot confirm a proof and filters nothing. The per-reason ledger, which needs those
rules, is off with it.
Reason: an adversarial review of `minimal-v0.1` showed that G8 was the only route to "safe on
evidence" and that units with a call, a rebinding or an integer in a channel keyword passed
through it, while its measured benefit was 1 unit on the fixture, 0 on third-party snapshots
and 0 of 93 on gate-v2.

Unchanged: Bandit, the seven Semgrep detection rules, the two CodeQL standard queries and the
wrapper query, the call locator `python-sinks-v3`, the per-candidate rule
for partial runs, the review scope `review-scope-v1` and the two lists `evidence-list-py-v2`.
Rule G2 (a literal command by the project's own proof and Bandit's rating) is still present; in the
composite its proposals are reviewed by the shared safety policy, which names the call's inherited
working directory and standard input as conditions, so they are kept in the cautious mode.
