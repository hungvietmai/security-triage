# CWE-78 construction-evidence pack for JavaScript/TypeScript, CodeQL js-0.1

The scan worker runs these queries as the adjudication step of the experimental
`command-injection-v0.4` profile, on the CodeQL database the scan already created for
JavaScript and TypeScript (step `codeql-evidence`). They use CodeQL 2.27.1 and
`codeql/javascript-all` 2.10.2 from the pinned bundle; `codeql-pack.lock.yml` pins every
dependency. The profile pins `qlpack.yml`, the lock, `CommandConstruction.qll` and both queries by
SHA-256.

| Query | ID | Reports |
|---|---|---|
| `queries/shell_command_calls.ql` | `st/cwe-78-js/shell-call` | **Control.** Every `child_process.exec` or `execSync` call the pack understands (API graphs: `require`, destructuring, `import`, `node:` prefix), and calls of `util.promisify(child_process.exec)` |
| `queries/constant_or_numeric_command.ql` | `st/cwe-78-js/constant-or-numeric` | **Evidence.** The calls among those whose whole command line is proven built only from compile-time constants and numbers |

Both select the call itself, so a result's region is the call's span, the same span the sink
locator records. The results are evidence, never alerts: they carry the tool name
`codeql-evidence` and are not merged into review candidates.

## What the proof accepts

`CommandConstruction.qll` fails closed: `mayBeUnsafe` holds for every value it does not explain,
and a call is proven only when no part of its command line may be unsafe. It explains:

- constants: string, boolean and `null` literals, `undefined`, `void`, templates without
  placeholders;
- numbers: `+x`, `-x`, `~x`, `++`/`--`, arithmetic other than `+`, `Number()`, `parseInt()`,
  `parseFloat()`, `Number.parseInt/parseFloat`, the numeric functions of `Math` (`floor`, `max`,
  `round`… but not `Math.constructor`), `Date.now()` and `process.pid`;
- string concatenations and templates of explained parts; `toString`, `toLowerCase`, `trim` and the
  like of an explained receiver; `String(x)`; `join` of an explained array with an explained
  separator;
- a variable with exactly one definition, also when read from a nested function;
- a parameter of a closed function: declared once, never reassigned, every reference a direct
  call in the same file, at least one call, not exported, no `arguments`, no direct `eval`; every
  call must pass an explained argument (a missing one takes the default, which must be explained);
- array elements through array literals, `map` (the return values of a callback that is neither
  async nor a generator), `filter`, `sort`, `slice`, `reverse` and `split` of an explained string
  with no separator or a literal one, when the receiver is shown to be an array or a string and the
  array is not written (also from a nested function), given a mutating method, handed to a
  callback that takes the array itself, or passed elsewhere;
- the element parameter of a callback passed straight to `forEach`, `map`, `filter`, `some`,
  `every`, `find`, `findIndex` or `async.each`/`eachSeries`/`eachLimit`/`map`…, and the index
  parameter of the array methods when the receiver is shown to be an array; both must be plain
  parameters, not rest parameters or patterns.

A closed function must also have no name of its own (a named function expression can call itself
under it), and a parameter default must be explained even when every call passes an argument,
since an explicit `undefined` takes the default.

Two guards apply before anything is proven:

- **Built-ins.** If code in the scanned source writes a property of `Math`, `Number`, `String`,
  `Array`, `Object`, `process`, `Symbol`, `Promise`, the global object or the prototype of one of
  them, defines one with `Object.defineProperty` and the like, assigns one of those globals, or
  invokes the global `eval` or `Function`, nothing in the database is proven. CodeQL's own extern
  files, which declare the built-ins, are outside the source and do not count.
- **Scopes.** A file with a direct `eval` or a `with` statement has no proven call.

Anything else is unsafe: call results, property reads (`.length` and `.pid` of a started process
included), globals, `this`, `await`, parameters of any other function, variables written from
another function, spread arguments.

## How the worker uses it (filter rule G5)

A candidate is filtered only when every condition holds: the scan and the evidence step completed;
every call of the candidate is `child_process.exec` or `execSync` located by the sink locator; the
control query reports exactly that span; the evidence query reports exactly that span; no tool
claims a data flow to the call; and every other alert there comes from a rule known to match a
pattern only (claim family `audit`). Otherwise it stays in the main review list with the reason recorded
(`construction_query_did_not_examine_this_call`, `command_not_proven_constant_or_numeric`,
`construction_proof_contradicted_by_flow_claim`, `construction_proof_with_unresolved_claim`,
`evidence_step_failed`, `run_incomplete`). The
specification is [profiles/command-injection-v0.4/PRIORITY_V0_4.md](../../../profiles/command-injection-v0.4/PRIORITY_V0_4.md).

## Limits

- A number can still be an option: `kill -1` (argument injection, CWE-88).
- The call's options (`cwd`, `env`, `shell`) are not examined.
- A constant command can still expand environment variables in the shell.
- Built-ins replaced at run time without source code that shows it (prototype pollution through
  attacker-chosen keys, a library loaded from outside the scanned source) are outside the pack's
  assumptions.

## Tests

Every shell call in `tests/` is marked `// proven` or `// kept`. `tests/check.py` builds one
database per suite from a copy of the files and runs both queries; the control query must report
every marked call and nothing else, the evidence query exactly the proven ones:

| Suite | Files | What it checks |
|---|---|---|
| `main` | `cases.js`, `cases.mjs` | the forms the pack proves and their near misses |
| `adversarial` | `adversarial.js` | code an adversarial review wrote to get an injectable command proven; a literal command in the same database must still be proven |
| `scopes` | `adversarial-scopes.js` | a direct `eval` and a `with`: nothing proven |
| `builtins` | `adversarial-builtins.js` | replaced built-ins: nothing proven, not even a literal command |

Run it in the worker image:

```bash
docker compose exec -T worker python - < rules/codeql/command-injection-evidence-js-v0.1/tests/check.py
```

or, before the image contains the pack, in a throwaway container from the same image:

```bash
docker run --rm -v "$PWD/rules/codeql/command-injection-evidence-js-v0.1:/srv/pack-src:ro" \
  -e EVIDENCE_PACK=/tmp/pack --entrypoint sh security-triage-worker:latest \
  -c 'cp -r /srv/pack-src /tmp/pack && python /tmp/pack/tests/check.py'
```

Do not edit the pinned files of this pack: a new evidence version needs a new pack directory and
profile.
