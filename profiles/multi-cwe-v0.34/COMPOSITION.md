# Composite profile `multi-cwe-v0.34`

Status: experimental, unregistered. No held-out measurement is claimed.

This is `multi-cwe-v0.33` with only its Python CWE-78 member replaced by
`command-injection-py-v0.2`, retaining the explicit `languages: ["python"]` scope.
Composition remains `family-composition-v0.3`. All other members keep their
manifest path, hash, order and language scope, including JavaScript/TypeScript
CWE-78 `command-injection-js-v0.2`.

The new member preserves v0.1 detection and filtering. Its B2 wrapper-call
claim is now audit-oriented: on completed Python runs B2-only units join
reference; two distinct tools or a non-audit standard flow claim keep a unit
on review. Incomplete runs keep all review units on review. B2 still counts
in the full list (LT), and lists do not change dispositions.

Tools, timeouts and maximum scan time are unchanged from v0.33. Neither the
member nor this composite is registered in settings, the API schema or form.
