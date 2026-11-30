# Scan profile `command-injection-py-v0.3`

Status: experimental, unregistered, Python only. Supersedes `command-injection-py-v0.2`.
No held-out measurement or new development gate result is claimed.

Six of the 36 development runs were partial. This member opts into two changes:

- `python_locator: python-sinks-v3` traverses the AST with an explicit stack,
  avoiding the recursive v2 traversal's `RecursionError` on deep nesting, including
  a 600-term addition around `pexpect.spawn(cmd)`. Records match v2 wherever v2 parses.
- `review_list: evidence-list-py-v2` uses per-file coverage on partial runs.
  Units in files named by a partial Semgrep/Bandit step or unparsed by the locator
  stay on review with `file_complete: false`. Other files use py-v1's corroboration
  rule: two distinct tools or a non-audit flow claim keep a unit on review;
  otherwise it joins reference. Completed-run list records remain py-v1's records.

A failed or missing required step, a partial CodeQL step, or a partial step with
unknown file coverage keeps every review-disposition unit on review with py-v1's
incomplete-run record and `run_complete: false`. Evidence steps absent by design
after partial detection do not count as missing required steps.

`python.json` differs from v0.2 only in `config_id`, `purpose`, `python_locator`
and `review_list`. The B2 audit claims table `rule-claims-py-v2.json`, rules,
query packs and policy are reused at their existing paths with current SHA-256
pins. Detection, evidence passes, filters, review scope and timeouts are unchanged.
The new list filters nothing: reference units remain stored and exported.
Dispositions must equal v0.2's for identical inputs; synthetic scan-task workflows
check this, including partial runs and the deep-expression case. This is not a
claim that a new gate has passed.

`multi-cwe-v0.35` uses this member only for Python CWE-78. Neither profile is
registered in settings, the API schema or the form. Existing profiles remain immutable.
