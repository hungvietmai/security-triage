# Scan profile `command-injection-js-v0.2`

Status: experimental, unregistered. Specification: `docs/plans/cwe78-js-corroboration.md`.

JavaScript/TypeScript only, like `command-injection-js-v0.1`. Its configuration is a byte
copy of v0.1 with only `config_id` and `review_list` changed: it selects `evidence-list-v2`.
The policy, rule claims, Semgrep rules, sink locator and CodeQL pack keep v0.1's paths and hashes.

After adjudication and review scope, a unit still under review belongs on the review list
only at P1/P2 with two distinct tools or a flow claim whose `audit_oriented` is false.
Every other unit under review belongs on the reference list. Missing tools or finding
evidence do not establish corroboration. Disposition, priority, alerts and adjudication
records stay unchanged; reference units remain stored and under review.

This profile is not registered as an application scan mode and has no new measurements.
