# Scan profile `command-injection-py-v0.2`

Status: experimental, unregistered, Python only. Supersedes `command-injection-py-v0.1`.
No held-out measurement is claimed.

On 30 November 2026 the owner chose to send B2-only units to the reference list.
In the 30 completed development gate runs, 244 of 341 review-list units held only
B2 alerts, across 18 completed-run repositories. B2-only units occur in 20
repositories across all 36 runs (18 completed, two partial); the earlier review's
"20 repositories" described that wider population. This decision uses development data only.

The only rule-claim change from `rule-claims-py-v1` is
`st/cwe-78-py/wrapper-call-site`: `claim_family: audit`, `audit_oriented: true`.
The query still reports non-literal wrapper call sites, but that alone no longer
qualifies as a non-audit flow claim for `evidence-list-py-v1`.
B2-only units therefore join `reference` on completed runs. A B2 unit backed by
Bandit or Semgrep, or by a standard non-audit flow claim, stays on `review`.
Incomplete runs keep every review-disposition unit on `review`.

B2 still contributes to LT (the full list: review plus reference); reference
units remain stored, exported and under review. The list is not a filter.
The gate carry-over is documented in
`artifacts/cwe78-py-both/gate/V0.2-NOTE.md`; the measured v0.1 gate is unchanged.

`python.json` differs from v0.1 only in `config_id` and `purpose`. All other
configuration, detection, location, policy, evidence passes, timeouts and review
scope are unchanged. Rules, packs and policy are referenced at the original
paths and pinned by current SHA-256, rather than copied or edited. Inherited
claims are unchanged except for the B2 entry and the table's version metadata.
No new filter is added. The disposition equality claim is checked on synthetic
scan-task workflows and carried over on stored gate data only when no B2 unit
has a located sink; it is not a claim about every possible future input.

`multi-cwe-v0.34` uses this member only for Python CWE-78. The previous member
and composite remain immutable and available by their original paths.
