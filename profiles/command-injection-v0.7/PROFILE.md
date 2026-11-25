# Scan profile `command-injection-v0.7` (experimental)

CWE-78, JavaScript/TypeScript and Python. Detection, the merge and the priority policy are those of
`command-injection-v0.6`, byte for byte: the same Semgrep rules, CodeQL queries, Bandit tests (JSON
report converted to SARIF), sink locators, rule claims and policy. Only the Python adjudication block
differs; the JavaScript/TypeScript configuration is the file of `command-injection-v0.3`.

## What changes

1. **Adjudication reason by reason** (`"reasons": "per-reason-v1"`, decisions `adjudicate-v0.7-per-reason`).
   Every alert of a candidate is one reason a tool gives. The decision records a ledger with one entry
   per alert: its claim family (data flow or pattern), argument role, status and the rule whose
   evidence refuted it, or the code that keeps it. Statuses:
   - `refuted`: a named rule's evidence answers this reason;
   - `refuted_under_assumption`: answered, under assumption A1 below (Bandit B607 only);
   - `open`: no evidence answers it;
   - `contradicted`: a proof that the command is constant meets a flow claim that stays unrefuted;
   - `not_checked`: data the decision needs is missing (incomplete run, failed evidence step, a file
     some tool did not analyse).

   A candidate leaves the review list only when every reason is refuted. Flow claims are refuted only
   by flow evidence: G1 (the CodeQL safety-evidence query no longer reports the flow) and G3 (every
   reported path passes through an assignment in a branch that never runs). Pattern claims are refuted
   only by a proof that the command is constant: G2 (the whole command a string literal, with Bandit's
   LOW rating as second source) or G8 below. A flow claim never counts as refuted by a constant proof:
   the two disagree, and the candidate is kept. Bandit B609 (a wildcard in a shell command) is never
   answered by a constant command.

   Compared with `command-injection-v0.6`, a G1 or G3 filter now also needs every pattern claim at the
   call refuted, so the mode is stricter there.

2. **Rule G8, constant argument list.** For `subprocess.run`, `call`, `check_call`, `check_output` and
   `Popen`, two sources must agree on the exact call:
   - the project's proof `constant_argv_v1` (`backend/app/triage/argv_proof.py`). The argument list is a
     list or tuple written at the call. Every element is one string literal (adjacent literals included)
     or `sys.executable`, with `sys` bound only by a top-level `import sys`. No other positional
     argument is passed, and no keyword except inert ones (`stdin`, `stdout`, `stderr`, `capture_output`,
     `text`, `universal_newlines`, `check`, `cwd`, `timeout`, `encoding`, `errors`, `bufsize`,
     `close_fds`, `start_new_session`, `input`, and `shell` as a literal). The call's lines are ASCII,
     so Python and Semgrep count columns alike;
   - Semgrep CE: `st-argv-element` must report every element of the proof, and
     `st-argv-constant-element` must report each of them as constant.

   Both rules are in `rules/semgrep/command-injection-evidence-v0.2/evidence.yaml`, which also holds the
   three dead-branch rules of version 0.1 byte for byte, so G3 reads the same evidence as before.

## Assumption A1

The runtime, the executable search path and the environment are trusted, as G2 already assumes. Under
it, Bandit B607 ("process started with a partial executable path") is answered when the program is a
proven string literal: data cannot choose the program, and the search path is not data. A filtered
candidate that relies on A1 records `"assumptions": ["A1"]`.

## Partial runs

As in `command-injection-v0.6` (`"partial_runs": "per-candidate-v1"`): on a partial run, only the local
rules G2 and G8 may act, and only on a candidate whose file every detection step and the sink locator
analysed. Flow claims are then `not_checked`. G8 also needs the Semgrep evidence step to be complete.

## Traceability

The unit read (`GET /scans/{id}/units/{unit_id}`) returns the decision with its ledger. In
`GET /scans/{id}/report.sarif`, each original alert of a candidate decided this way carries
`properties.securityTriage.reason` (`status`, `claimFamily`, `refutedBy`, `keptBecause`).
