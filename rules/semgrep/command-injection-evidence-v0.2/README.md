# Semgrep CE evidence rules for CWE-78 Python, version 0.2

Pinned by the scan profile `command-injection-v0.7` (`adjudication.semgrep_evidence`, version `0.2`). The
worker runs `evidence.yaml` once per Python scan, in the step `semgrep-evidence`, with the worker's own
target selection (`worker-controlled-v1`: only `node_modules/` is skipped). Its results are evidence, never
alerts.

## Rules

| Rule | Used by | Reports |
|---|---|---|
| `st-cmd-flow-none` | G3 | the control taint rule of version 0.1 |
| `st-cmd-flow-all` | G3 | the same flows minus those through a branch that never runs |
| `st-dead-assignment` | G3 | the right-hand side of each dead assignment |
| `st-argv-element` | G8 | every element of a list or tuple written as the argument list of `subprocess.run`, `call`, `check_call`, `check_output` or `Popen` (positionally or as `args=`) |
| `st-argv-constant-element` | G8 | the elements among those that are one string literal (adjacent literals included, prefixes `r`, `u`, `b`) or `sys.executable` |

The three G3 rules are those of `../command-injection-evidence-v0.1/dead-branch.yaml`, byte for byte, so rule
G3 reads the same evidence under `command-injection-v0.7` as under `v0.6`.

## Why the constant-element rule has a regular expression

`metavariable-pattern` matches anywhere inside the bound element, so the pattern `"..."` alone also accepts
`"%s" % v`, `"{}".format(v)` and `f"a{v}b"`, which hold a literal. The `metavariable-regex` makes the whole
element text one literal, or `sys.executable`. A name that Semgrep's constant propagation knows to be a string
is therefore not reported as constant; the project's proof (`backend/app/triage/argv_proof.py`) does not accept
names either, so the two sources accept the same elements.

## How rule G8 reads them

G8 needs both sources on the exact call. The project's proof lists the element spans of the located call.
`st-argv-element` must report every one of them, which shows Semgrep enumerated the same elements.
`st-argv-constant-element` must report every one of them as constant. A missing element leaves the reason open
(`argv_proof_not_confirmed_by_semgrep`). A failed or partial evidence step leaves it unchecked
(`evidence_step_failed`).

## Checks

`tests/check.py` runs both groups of rules with the pinned Semgrep:

    docker compose exec -T worker python - < rules/semgrep/command-injection-evidence-v0.2/tests/check.py

- `tests/cases.py` is version 0.1's file: 13 dead-branch cases;
- `tests/argv_cases.py` holds 14 argv cases: 6 constant, 8 open (a parameter, f-strings, `+`, `.format`, `%`,
  a starred element, a name).

27/27 pass in the worker image (Semgrep CE 1.178.0).
