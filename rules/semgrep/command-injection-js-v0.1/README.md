# command-injection-js-v0.1

Project-written Semgrep detection rules for CWE-78 in JavaScript/TypeScript. Each rule reports a
call that starts a shell with a command that is not made of string literals, in a form the pinned
upstream rules and ESLint do not name. They are audit rules: a report says "this call runs a
shell command built from non-literal parts", not "this value comes from outside".

| File | Rule | Reports |
|---|---|---|
| `promisified-exec.yaml` | `st-js-promisified-exec` | a call of `promisify(exec)` (destructured, imported, renamed, namespace or inline `require` form) whose command is not a string literal |
| `spawn-shell-variable.yaml` | `st-js-spawn-shell-variable` | `spawn`, `spawnSync`, `execFile` or `execFileSync` with a non-literal command and an options variable bound to an object that sets `shell` (not `shell: false`) |
| `spawn-cmd-shell.yaml` | `st-js-spawn-cmd-shell` | `spawn`/`spawnSync` of `cmd` or `cmd.exe` with `/c` (or `/k`) and an element that is not a string literal |
| `execfile-shell.yaml` | `st-js-execfile-shell` | `execFile`/`execFileSync` of `cmd`, `cmd.exe` or an sh-family shell with `/c` or `-c` and an element that is not a string literal |

One rule per file: the scan pipeline pins and verifies each rule file by its SHA-256.

## Where the rules come from

They were written from the five labelled cases of the held-out set H2
(`experiments/evaluation/cwe78-js-ghsa-v0.4/`) that Semgrep, ESLint and CodeQL all missed; H2 had
already been measured and is development data from then on (`docs/plans/pipeline-v2.md`, section 22).
That the rules report those cases is therefore not evidence that they find new ones.

## Limits

- Pattern rules: no data flow. A command built from values the program itself sets is reported too.
- `spawn-shell-variable` needs the options object to be assigned as an object literal in a scope
  that encloses the call; options built by spreading or changed later are not seen.
- An argument list after `/c` or `-c` is "all literals" only up to three elements.
- `execa`, `cross-spawn`, `zx`, `node-pty` and `mz/child_process` are not covered.

## Checks

```
docker run --rm --network none -v <repository>:/repo:ro <worker image> \
    python /repo/rules/semgrep/command-injection-js-v0.1/tests/check.py /repo
```

`tests/cases.js` holds the synthetic cases (23: 13 reported, 10 quiet); the file is parsed, never
executed.
