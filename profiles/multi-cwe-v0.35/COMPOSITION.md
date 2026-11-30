# Composite profile `multi-cwe-v0.35`

Status: experimental, unregistered. No held-out measurement or new gate result is claimed.

This is `multi-cwe-v0.34` with only its Python CWE-78 member replaced by
`command-injection-py-v0.3`, retaining the explicit `languages: ["python"]` scope.
Composition remains `family-composition-v0.3`. All other members keep their
manifest path, current SHA-256, order and language scope, including
JavaScript/TypeScript CWE-78 `command-injection-js-v0.2`.

The Python member opts into the iterative `python-sinks-v3` locator and the
per-file `evidence-list-py-v2` review list. On partial Semgrep/Bandit runs with
known file coverage, units in incomplete files stay on review and other files
use the existing corroboration rule. Unknown coverage or partial CodeQL keeps
every review unit on review. Complete-run lists and all dispositions equal v0.2's;
the B2 claims remain audit-oriented. See the member's `PROFILE.md` for the
development motivation, coverage rules and synthetic validation limits.

Tools, evidence passes, filters, timeouts and maximum scan time are unchanged
from v0.34. Neither the member nor this composite is registered in settings,
the API schema or the form.
