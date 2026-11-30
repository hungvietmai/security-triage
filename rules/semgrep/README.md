# Semgrep rules

This folder holds the **evidence rule packs** the scan worker runs in its adjudication step,
and five detection packs (below). Evidence results are evidence about existing alerts, never
alerts of their own.

| Pack | Used by | What it shows |
|---|---|---|
| [command-injection-evidence-v0.1/](command-injection-evidence-v0.1/README.md) | `command-injection-v0.2` and `-v0.3`, Python, filter rule G3 | Request data reaches a command only through an assignment in a branch that never runs |
| [command-injection-evidence-js-v0.1/](command-injection-evidence-js-v0.1/README.md) | `command-injection-v0.3`, JavaScript/TypeScript, filter rule G4 | The command string of an `exec`/`execSync` call is a compile-time constant |

Each pack is pinned by SHA-256 in the profile that uses it and has synthetic cases with a check
script under `tests/`. Do not edit a pack; a new version needs a new directory and profile.

Five **detection** packs live here too; their results are alerts of their own:

| Pack | Used by | What it is |
|---|---|---|
| [sql-injection-v0.1/](sql-injection-v0.1/README.md) | `sql-injection-v0.2` (member of `multi-cwe-v0.3`) and `sql-injection-v0.3` (member of `multi-cwe-v0.4`), pass `semgrep-sql-injection`, Python and JavaScript/TypeScript | 37 unchanged upstream CWE-89 rule files of `semgrep/semgrep-rules` at `a84ff9cc`, chosen mechanically; each file pinned by SHA-256 with its rule ID and upstream rule ID |
| [command-injection-js-v0.1/](command-injection-js-v0.1/README.md) | `command-injection-v0.11` (experimental), JavaScript/TypeScript, in the Semgrep step of the primary pipeline | Four project-written CWE-78 rules, one per file, for a shell command built from non-literal parts in forms the upstream rules and ESLint do not name (promisified `exec`, `shell` set through an options variable, `cmd /c`, `execFile` of a shell); classified as audit claims by `profiles/command-injection-v0.11/rule-claims-v4.json` |
| [command-injection-py-v0.1/](command-injection-py-v0.1/README.md) | Unregistered `command-injection-py-v0.1`/`v0.2`, Python, primary Semgrep step; composites `multi-cwe-v0.33`/`v0.34` | Three B1 audit rules: `st-py-asyncio-shell`, `st-py-pexpect`, `st-py-anyio-process`; non-literal commands or arguments to asyncio, pexpect and anyio process calls. Synthetic checks: `tests/check.py` (Semgrep 1.178.0) |
| [path-traversal-py-v0.1/](path-traversal-py-v0.1/README.md) | `path-traversal-v0.6` (experimental member of `multi-cwe-v0.29`), pass `semgrep-path-traversal`, Python | 5 unchanged upstream CWE-22 rule files, chosen by a selection rule written and hashed before any run |
| [cross-site-scripting-py-v0.1/](cross-site-scripting-py-v0.1/README.md) | `cross-site-scripting-py-v0.1` (experimental member of `multi-cwe-v0.29`), pass `semgrep-cross-site-scripting`, Python | 23 unchanged upstream CWE-79 rule files (6 taint rules, 17 pattern rules), same selection rule; the 7 rules that read template files are left out |

Erratum for the pinned Python pack: `st-py-pexpect` inspects `args` as well as the command,
although its message mentions only the command. B1 rules also report `f"ls"` without
placeholders. These are disclosed limits; pinned rule bytes and pack README stay unchanged.

Detection and locator rules live elsewhere, versioned with the research that pins them:

- `experiments/rules/batch-01/` (JavaScript) and `experiments/rules/python-upstream/` (Python):
  the eight unchanged upstream CWE-78 rules of the `command-injection-*` profiles.
- `experiments/locators/sink-locator-v0-javascript.yaml` and `sink-locator-v1-javascript.yaml`:
  the rules that locate `child_process` calls for merging. v1 (profile v0.3) contains every v0
  rule and adds two-step aliases, destructuring, promisified functions, inline `require` and
  the `node:` prefix; `experiments/locators/check_sink_locator_v1.py` checks its 19 cases.
  `sink-locator-v2-javascript.yaml` (profile `command-injection-v0.11`) holds v1's rules under new
  IDs and adds `promisify()` of a destructured or imported member, also renamed;
  `check_sink_locator_v2.py` checks its 30 cases in the worker image. v1 is pinned by measured
  profiles and stays as it is.
- `experiments/rules/`: the upstream `detect-child-process` copy and its direct-alias
  development variant (see `experiments/rules/README.md`).
- `experiments/owasp-bp-pilot/semgrep_rules.json`: the 61 community Python rules used as a
  control in the CWE-22 study.
