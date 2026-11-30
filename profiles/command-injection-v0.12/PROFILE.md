# Scan profile `command-injection-v0.12`

CWE-78, JavaScript/TypeScript and Python: the member of the deep-review scan mode from 2026-11-26.

It recombines two existing configurations and adds nothing of its own:

- **Python:** the configuration file of `command-injection-v0.10`, by reference (the same bytes): reason
  ledger, rules G1, G2, G3, G8 and G9 (the constant-origin proof confirmed by Joern, optional in the
  worker image) and the review scope for test code.
- **JavaScript/TypeScript:** the configuration file of `command-injection-v0.11`, by reference (the same
  bytes), with sink locator v2: the four project Semgrep rules of
  `rules/semgrep/command-injection-js-v0.1/`, the four upstream rules, ESLint, the two CodeQL queries,
  rule G4 and the review scope for `test`, `tests` and `testing` folders.

Rule claims are `profiles/command-injection-v0.11/rule-claims-v4.json` and the priority policy is that of
every member since v0.2, both by reference. A JavaScript/TypeScript scan with this profile therefore
decides as `command-injection-v0.11` does, and a Python scan as `command-injection-v0.10` does; a
Python assessment differs from v0.10's only in the two provenance values `rule_claims_version` and
`rule_claims_sha256`.

On a worker built without Joern, rule G9 filters nothing, as in v0.10.

## Evidence

- The JavaScript/TypeScript configuration was measured once on the held-out set H3-JS as the member
  `command-injection-v0.11` (2026-11-26, `docs/plans/pipeline-v2.md`, section 22.7): eligible by the
  pre-registered rule; 18 of 21 cases found against 13 for the configuration it replaces; five cases only
  through the project rule for a promisified `exec`; requirement 1 not met (its review list holds more
  false positives than any single tool's). Labels by AI assistants, not reviewed by the owner.
- The Python configuration is the one measured as `command-injection-v0.10` on the third CWE-78 Python
  test set (section 14 of the same plan).
- This combination itself was not measured: it is the two measured configurations side by side, one
  per language.

## Known limits, unchanged from v0.11

- An alert of a project rule outside any located call becomes a unit at tier U.
- The review scope is by folder; a test file in the repository root is not left out.
- Three of the four project rules have no evidence on unseen code.
