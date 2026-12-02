# command-injection-py-v0.4 (experimental, unregistered)

Python CWE-78 member: `command-injection-py-v0.3` unchanged (detection, policy, rule claims, sink
locator v3, review scope, `evidence-list-py-v2`, rules G1, G2, G3, G8 and their evidence), with two
opt-in adjudication keys:

- `constant_scope: exec-forms-v1` (`backend/app/triage/constant_scope.py`) — after the reason
  ledger, a candidate filtered by G2 or G8 keeps its filter only when its stored proof says what
  runs. A constant command that hands control to a target the proof does not contain (a task
  runner or build tool reading project configuration through the working directory, a script or
  program given by a path relative to the working directory, an interpreter or shell reading its
  program from standard input, inline code that starts processes, shell text computed at run time)
  is kept with `constant_command_target_not_in_evidence`. The forms are defined by
  `backend/app/triage/exec_forms.py` (exec-forms-v1) from the program's basename and arguments.
  Commands that rest only on the runtime (PATH, `sys.executable`, a module search path, a package
  installed by name) stay filtered, with their assumptions recorded; commands proven on evidence
  alone (absolute program, shell builtins) stay filtered.
- `assumption_record: assumption-record-v1` (`backend/app/triage/evidence_record.py`) — every
  decision stores `adjudication.evidence_record`: rules, evidence references, the weakness each
  rule assessed, typed assumptions and gaps, validity scope and the state (safe on evidence,
  conditional, not enough evidence).

Nothing is filtered that `command-injection-py-v0.3` keeps. Rule G9 is not part of this member; a
config that names both `constant_origin` and `constant_scope` is refused. The assumptions about the
runtime are accepted as under assumption A1; a policy that does not accept them is specified apart
(`artifacts/post-h7-improvement/EVIDENCE/HANDOVER/`, N3) and not part of this member.

Card and measurement: `artifacts/post-h7-improvement/EVIDENCE/N1-INDIRECT/`, `N2-RECORD/`.
