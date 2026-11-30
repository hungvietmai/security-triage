# Scan profile `command-injection-v0.11` (experimental)

CWE-78, JavaScript/TypeScript and Python. The Python configuration is the file of
`command-injection-v0.9`, by reference: the same bytes, so Python detection, merge, adjudication
and review scope are v0.9's. The priority policy is that of v0.9 too. Everything this profile adds
is in the JavaScript/TypeScript configuration, which is the file of `command-injection-v0.3` (the
JavaScript/TypeScript configuration of v0.9) plus the three changes below.

## What changes for JavaScript/TypeScript

1. **Sink locator v2** (`experiments/locators/sink-locator-v2-javascript.yaml`): the nine rules of
   v1 under new IDs, plus one that locates a call of a name bound to `promisify(exec)` or
   `promisify(execFile)` where `exec`/`execFile` is a destructured or imported member of
   `child_process` (also renamed). The reader (`backend/app/triage/sinks_javascript.py`) resolves
   such a name only for results of the v2 locator; a result of v0 or v1 is read as before.
2. **Four project Semgrep rules** (`rules/semgrep/command-injection-js-v0.1/`, one rule per file):
   `st-js-promisified-exec`, `st-js-spawn-shell-variable`, `st-js-spawn-cmd-shell` and
   `st-js-execfile-shell`. Each reports a call that starts a shell with a command that is not made
   of string literals, in a form the four pinned upstream rules and ESLint do not name. They run in
   the same Semgrep step as the upstream rules.
3. **Review scope** `"review_scope": "review-scope-v1"`: after adjudication, a unit that is still
   in the review list and lies in a `test`, `tests` or `testing` folder gets the disposition
   `out_of_scope` (decision `S1_OUTSIDE_REVIEW_SCOPE`), as for Python since v0.9. The scope's file
   name patterns (`test_*.py`, `*_test.py`, `conftest.py`) are Python's and match no
   JavaScript/TypeScript file. `backend/app/scanners/profile.py` accepts a scope on a JavaScript
   config from this profile on.

## Rule claims

`rule-claims-v4.json` is `rule-claims-v3.json` (every entry and every other key unchanged) plus one
entry per project rule: tool `semgrep`, `claim_family` `audit`, `audit_oriented` true, `source_type`
`unknown`, `definition_sha256` the SHA-256 of the rule file. A report of these rules therefore says
"this call runs a shell command built from non-literal parts", never "this value comes from
outside": by the priority policy it is an audit claim like ESLint's, and it cannot stand in for a
flow claim.

The policy file is v0.2's, unchanged. Its `rule_claims` field still names `rule-claims-v3`, the
table it was written against; a scan loads the table this manifest names (`rule_claims`), and the
ordered decision list reads only the claim family, the audit mark and the source type, which v4
defines for the new rules in v3's terms. Every assessment records `rule_claims_version` and
`rule_claims_sha256`, so a Python assessment of this profile differs from v0.9's in these two
provenance values and in nothing else.

## What stays

- Tools and versions, the four upstream Semgrep rules, ESLint `security/detect-child-process`, the
  two CodeQL queries, Semgrep's file selection, the merge at located calls and the priority policy.
- Adjudication: for JavaScript/TypeScript only rule G4 (a constant command of `exec`/`execSync`)
  can filter, as in v0.3. No filter rule is added. G4's evidence rule names `exec` and `execSync`
  with a string literal; a promisified call is not in its patterns and the project rules do not
  report a literal command.
- Order: adjudication first, scope after. A unit an evidence rule filtered keeps its record in any
  file. A unit out of scope is stored, exported and counted apart (`out_of_scope`); it is neither in
  the review list nor in the filtered list.

## What to expect

- More review items, not fewer alerts: the rules add alerts where no tool reported, and the v2
  locator turns some alerts that had no located call into candidates of that call.
- A call the reader cannot take apart makes the locator step, and the scan, partial, as before:
  nothing is filtered then and every alert is kept.
- The scope is a decision about which files a reviewer reads first, not evidence that an alert is
  false. A real vulnerability in a test folder is not in the review list under this profile; it is
  still in the scan.

## Evidence so far

Development data only. The rules and the locator form were written from the five labelled cases
of the held-out set H2 (`experiments/evaluation/cwe78-js-ghsa-v0.4/`) that Semgrep, ESLint and
CodeQL all missed; that the profile reports those cases is not evidence that it finds new ones. On
the stored scans of H2 and of the 84 labelled npm packages the scope's pattern leaves out 4 of 48
and 0 of 145 review items and no labelled site; patterns specific to JavaScript test code
(`__tests__/`, `spec/`, `*.test.*`, `*.spec.*`) would add 0 and 1, and that one item carries a
label (undetermined), so no new scope was defined.
Nothing has been measured on unseen data. Status and gates: `docs/plans/pipeline-v2.md`,
section 22.

## Comparing with a tool run alone

A comparison of this profile's review list with a single tool's list must leave the same files out
of the tool's list. Otherwise the difference measures the path filter, not the pipeline.
