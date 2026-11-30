# Composite profile `multi-cwe-v0.33`

Status: experimental, unregistered. No new measurements are claimed.

This is `multi-cwe-v0.32` with only its Python CWE-78 member replaced by
`command-injection-py-v0.1`, explicitly scoped to `languages: ["python"]`.
The composition remains `family-composition-v0.3`. Every other member retains v0.32's
manifest path, hash, order and language scope, including `command-injection-js-v0.2`
for JavaScript/TypeScript CWE-78.

The Python member retains v0.9's policy, filters, tools and timeouts, and adds locator v2,
three B1 Semgrep pattern rules, the B2 CodeQL wrapper-call query alongside byte copies of
the two standard queries, and `evidence-list-py-v1`. A unit still under review joins
`review` when two distinct tools or a non-audit flow claim back it, regardless of priority;
other such units join `reference`. An incomplete Python run keeps its review units on
`review`. Reference units keep disposition `review` and remain stored and exported.
No new filter condition is introduced.

The maximum scan time is unchanged from v0.32: the added query runs within the existing
Python CodeQL pass and the added rules within the existing Semgrep pass. This composite
and its new Python member are not registered in settings, the API schema or the form.
