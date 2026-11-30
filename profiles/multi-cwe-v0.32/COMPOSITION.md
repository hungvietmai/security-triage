# Composite profile `multi-cwe-v0.32`

Status: experimental, unregistered. Specification: `docs/plans/cwe78-js-corroboration.md`.

This is `multi-cwe-v0.28` with its JavaScript/TypeScript CWE-78 member replaced by
`command-injection-js-v0.2`, selecting `evidence-list-v2`. A P1/P2 unit still under review
needs two distinct tools or a non-audit flow claim to join the review list; other units
under review join the reference list. Dispositions, priorities, alerts and adjudication
records do not change. Reference units are stored and under review.

The Python CWE-78 member remains `command-injection-v0.9`, restricted to Python.
Every other member retains v0.28's manifest path, hash and scope. The composition remains
`family-composition-v0.3`; Python assessments and the maximum scan time remain v0.28's.

This profile is not registered as an application scan mode and has no new measurements.
