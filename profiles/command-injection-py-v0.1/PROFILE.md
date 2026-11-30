# Scan profile `command-injection-py-v0.1`

Status: experimental, unregistered, Python only. No new measurements are claimed.

This member starts from `command-injection-v0.9/python.json`. It keeps that configuration's
tools, versions, timeouts, four upstream Semgrep rules in their original order, Bandit JSON
report, priority policy v0.2, per-candidate partial-run scope, per-reason adjudication, G1/G2/G3/G8
evidence and test-code review scope. The policy is referenced from `command-injection-v0.2`.

## Additional detection and location

`python_locator: python-sinks-v2` selects the opt-in locator that retains the original Python
sinks and adds `pexpect.spawn`, `pexpect.run`, `pexpect.popen_spawn.PopenSpawn`,
`anyio.run_process` and `anyio.open_process`. Their canonical callees are their sink kinds.

Three project Semgrep rules follow the four upstream rules, preserving staged upstream names:
`st-py-asyncio-shell`, `st-py-pexpect` and `st-py-anyio-process`. These B1 pattern rules have
claim family `audit`, are audit-oriented and have unknown source type. A pattern alert alone
does not establish data flow.

CodeQL runs `rules/codeql/command-injection-wrapper-py-v0.1`, pack
`security-triage/python-command-injection-wrapper@0.1.0`, using `codeql/python-all: 7.2.6`.
The two standard query files are byte copies of the queries v0.9 runs, with unchanged rule IDs
and definition hashes. `st/cwe-78-py/wrapper-call-site` adds B2 evidence: a project function
passes a parameter to a command-execution call by local data flow, and its caller supplies a
non-literal value for that parameter. Its reported location is the wrapper's call site.
The claim is `flow`, non-audit, with source type `unknown`; it does not assert a remote source
or exploitability. All runtime pack files and rule definitions are pinned by exact file bytes.

## Rule claims and lists

`rule-claims-py-v1.json` retains every entry of `command-injection-v0.2/rule-claims-v3.json`.
Only the two Python standard CodeQL entries' pack, query path and source description change
to identify the byte copies that run. The three B1 entries and the B2 flow entry are appended.
The inherited JavaScript claims remain in the table; this member configures only Python.

After adjudication and review scope, `review_list: evidence-list-py-v1` assigns each remaining
review-disposition unit to `review` when two distinct tools report it or a non-audit flow claim
backs it, regardless of priority. All other such units go to `reference`. An incomplete run
keeps its review units on `review` and records `run_complete: false`.

Lists change neither disposition nor priority. Reference units remain stored, exported and
under review. No filter condition is added beyond v0.9's Python configuration: the existing
proofs only handle their listed sink kinds. In particular, a B1-only anyio or pexpect unit is
kept with disposition `review` on the reference list, never filtered by this member.

The scanners are `codeql`, `semgrep` and `bandit`. The member is not an application scan mode;
`multi-cwe-v0.33` uses it for the Python scope of the `command-injection` family.
