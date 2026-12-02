# Composite profile `minimal-v0.2`

Status: the minimal candidate configuration v0.2 (coordinator's decision of 2026-12-02: `minimal-v0.1` with rule G8 unable to filter; `minimal-v0.1` is unchanged). It is a trial
candidate, not an accepted architecture; no held-out measurement is claimed for it.

Composition `family-composition-v0.3`: one member per analysis family and language, each
language with its own member that runs the scanners.

| Family | Language | Member | List rule |
|---|---|---|---|
| command injection | Python | `command-injection-py-min-v0.2` | two lists, `evidence-list-py-v2` |
| command injection | JavaScript/TypeScript | `command-injection-js-min-v0.1` | two lists, `evidence-list-v2` |
| path traversal | Python | `path-traversal-v0.5` | one list |
| path traversal | JavaScript/TypeScript | `path-traversal-js-v0.4` | one list |
| SQL injection | Python | `sql-injection-v0.10` | the list rooted in the base tool, `bandit-base-list-v1` |
| SQL injection | JavaScript/TypeScript | `sql-injection-v0.4` | one list |
| cross-site scripting | JavaScript/TypeScript | `cross-site-scripting-v0.1` | one list |
| SSRF | Python, JavaScript/TypeScript | `ssrf-v0.1` | one list |

`safety_policy` (`shared-safety-v1`, mode `cautious`): after a member's adjudication every
proposal of a rule to filter a unit is reviewed. A unit stays filtered only when its evidence
state is "safe on evidence", the code evidence is traceable to file and line and the coverage
of the analysis behind it is known; a conditional state and a state without enough evidence
are kept for review. The policy never filters a unit the member kept. Every unit of the scan
carries an evidence dossier (`evidence-dossier-v1`).

Off, against the product's default composite: the CodeQL evidence step and rules G1 and G3 of
Python command injection; the Semgrep evidence step and rule G4 of JavaScript command
injection. No member has rule G9 or a Joern step. The trusted-environment mode is not part of
this profile.

A state of evidence is not a verdict on the code. A list is a reading order and is never
counted as a reduction of false alerts.

## What changed against `minimal-v0.1`

Only the Python command-injection member: `command-injection-py-min-v0.2` has no Semgrep argument-list evidence, so rule G8 cannot confirm a proof and no unit is filtered by it. Rule G2's proposals are kept in the cautious mode (inherited `cwd` and `stdin` are named conditions). On the fixtures and stored sets this profile removes no unit.
