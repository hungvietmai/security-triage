# Member profile `command-injection-js-min-v0.2`

Status: member of the composite `minimal-v0.3` (CF-10, 2026-12-14). No held-out measurement is
claimed for it.

It is `command-injection-js-min-v0.1` with one key added to its language config:
`"javascript_locator": "javascript-sinks-v2"`. The sink locator's rule file and its Semgrep output
are unchanged; reader v2 (`backend/app/triage/sinks_javascript_v2.py`) reads them instead of
reader v1.

- A located call whose arguments reader v1 splits is read exactly as v1 reads it.
- A call v1 leaves out (its argument list holds a comment, a string or a regular expression with a
  bracket, such as `cp.exec(req.query.cmd /* ) */, done)`) or reads with unknown arguments is split
  by a lexer that follows strings, template literals, comments and regular-expression literals.
- Where any reading of the text is uncertain the call stays located with its span and
  `arguments_unknown`, so no proof can use its arguments.
- Only a located text that is not a call at all is still left out; the run is then partial, as
  with v1.

No rule of this member filters, and none may: `backend/app/scanners/profile.py` refuses the key on
a config with any adjudication key or with Bandit, and refuses it again before the reader runs.
A run that reader v2 makes complete would otherwise let a filter rule act while an alert inside a
callback is still attributed to the enclosing located call (not fixed).

Unchanged: the ESLint security plugin, the eight Semgrep rules, the two CodeQL standard queries
and the MCP query, the call locator's rule file, the review scope `review-scope-v1` and the two
lists `evidence-list-v2`.
