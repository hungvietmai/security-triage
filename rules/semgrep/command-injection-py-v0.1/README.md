# command-injection-py-v0.1

Project-written Semgrep detection rules for CWE-78 in Python. Each rule reports a call that starts a
process (or a shell) with a command that is not made of string or number literals, in an API the
pinned upstream Semgrep rules, Bandit and CodeQL do not name. They are audit rules: a report says
"this call runs a command built from non-literal parts", not "this value comes from outside".

| File | Rule | Reports |
|---|---|---|
| `st-py-asyncio-shell.yaml` | `st-py-asyncio-shell` | `asyncio.create_subprocess_shell` (also `import asyncio as x`, `from asyncio import create_subprocess_shell [as y]`) whose command, or any element of a list command, is not a literal |
| `st-py-pexpect.yaml` | `st-py-pexpect` | `pexpect.spawn`, `pexpect.run` (`command=`) and `pexpect.popen_spawn.PopenSpawn` (`cmd=`), in the forms `import pexpect [as px]`, `from pexpect import spawn, run`, `from pexpect.popen_spawn import PopenSpawn`, with a non-literal command or list element; for `pexpect.spawn` also a non-literal `args` value or non-literal element of the `args` list (positional second argument or `args=`) |
| `st-py-anyio-process.yaml` | `st-py-anyio-process` | `anyio.run_process`, `anyio.open_process` (`import anyio [as x]`, `from anyio import run_process, open_process`), with a non-literal command (`command=`) or list element |

One rule per file: the scan pipeline pins and verifies each rule file by its SHA-256.
Metadata: `cwe: "CWE-78"`, `confidence: LOW`, `category: security`, `subcategory: [audit]`,
`technology: [python]`. Pattern rules only, no taint mode; constant propagation is off.

## What is a literal

Quiet: a string literal (also raw, triple-quoted, adjacent literals), a number (int, hex, octal,
binary, float, exponent, imaginary, optionally signed), an empty list, and a list whose elements are
all such literals. Reported: names, f-strings with placeholders, concatenation or arithmetic, calls
(`" ".join(...)`), comprehensions, and a list with at least one non-literal element. Whether an
f-string with no placeholder counts as literal is not decided by the tests.

## Limits

- No data flow: a command built from values the program itself sets is reported, and a name bound to
  a literal (`cmd = "ls"; run(cmd)`) is reported too.
- Other process APIs (`trio`, `plumbum`, `sh`, `delegator`, ...) are not covered.

## Checks

```
docker run --rm --network none -v <repository>:/repo:ro <worker image> \
    sh -c "cd /repo/rules/semgrep/command-injection-py-v0.1 && python tests/check.py"
```

`tests/check.py` needs `semgrep` 1.178.0 on PATH; it copies the rules and `tests/cases_*.py` to a
temporary folder, scans them, compares with the `# ruleid:` / `# ok:` annotations and exits non-zero
on any mismatch. The fixtures are parsed, never executed.
