# CWE-22 server-chosen-path evidence pack for JavaScript/TypeScript, CodeQL js-0.1

The scan worker runs these queries for the experimental `path-traversal-js-v0.3` member of
`multi-cwe-v0.9`, in the pass `codeql-evidence-path-traversal`, on the CodeQL database the scan
already created for JavaScript and TypeScript, after the member's detection pass. They use CodeQL
2.27.1 and `codeql/javascript-all` 2.10.2 from the pinned bundle; `codeql-pack.lock.yml` pins every
dependency. The profile pins `qlpack.yml`, the lock, `PathConstruction.qll`, this README and both
queries by SHA-256.

| Query | ID | Reports |
|---|---|---|
| `queries/path_injection_sinks.ql` | `st/cwe-22-js/reported-path` | **Control.** Every place the standard `js/path-injection` query reports, at the same region; its related location is the call the path is an argument of |
| `queries/server_chosen_path.ql` | `st/cwe-22-js/server-chosen-path` | **Evidence.** The places among those whose whole value is proven chosen by the server, and whose every reported source is an uploaded file |

The results are evidence, never alerts. Rule G6 (`backend/app/triage/path_evidence.py`) reads them;
the specification is [profiles/path-traversal-js-v0.3/FILTER.md](../../../profiles/path-traversal-js-v0.3/FILTER.md).

## What the proof accepts

`PathConstruction.qll` is the fail-closed construction proof of the CWE-78 pack
(`../command-injection-evidence-js-v0.1/CommandConstruction.qll`), copied with its guards (replaced
built-ins, direct `eval`, `with`), its variables, closed functions and array rules, and these
leaves added:

- `path.join`, `resolve`, `normalize`, `dirname`, `basename`, `extname`, `relative`,
  `toNamespacedPath` (also `posix` and `win32`), `url.fileURLToPath` and the parts of `path.parse`,
  when every argument is explained;
- places the process or its operator choose: `__dirname`, `__filename`, `process.cwd()`,
  `os.tmpdir()`, `os.homedir()`, `path.sep`, `import.meta.url`/`dirname`/`filename`, and
  `process.env.X` unless some code writes `process.env`;
- random names: `crypto.randomUUID()`, `crypto.randomBytes(n).toString('hex' | 'base64url')`,
  `uuid` `v1`/`v4`/`v6`/`v7`, `nanoid()`;
- string methods that pass on characters of their receiver and arguments (`toLowerCase`, `slice`,
  `replace` with no function argument...);
- `X.path`, `X.destination` and `X.filename` where `X` is the file multer describes (`req.file`,
  an element of `req.files` or of one of its fields, or the element of a callback iterating over
  them), but only when **every** multer configuration in the database is proven:
  - every `multer(...)` call takes no argument or an object literal with only `dest`, `storage`,
    `limits`, `fileFilter`, `preservePath` (literal `false`) and `defParamCharset`; `dest` is
    explained; `storage` is a `diskStorage(...)` or `memoryStorage()` call;
  - every `diskStorage(...)` call takes an object literal with only `destination` and `filename`;
    `destination` is absent, explained, or a callback whose third parameter is only ever called
    directly with an explained second argument; `filename` is absent (16 random bytes in hex) or
    such a callback whose name has no `/` or `\` (constants without one, numbers, random names,
    `path.basename`/`extname` or a `path.parse` part of anything, and the raw `file.originalname`
    only when every package.json that declares multer pins 1.4.4-lts.N exactly, or 1.4.5-lts.N or a
    release from 2.0.0 on, optionally with `^` or `~`) and has an anchor: a number, a random name or
    a constant with a character other than `.`, also inside a nested concatenation;
  - no `preservePath` other than literal `false` anywhere, no object with `filename` and
    `destination` or `storage` that is not the argument of a recognised call, no other upload
    middleware imported (`express-fileupload`, `multiparty`, `formidable`, `busboy`, `multer-s3`...),
    no write to `req.file` or `req.files`, and no write to the location of an upload.

The evidence query also requires every source `js/path-injection` reports for the place to be
`req.file` or `req.files`.

## Library behaviour relied on

Read in multer 1.4.5-lts.2 and 2.0.2, busboy 0.2.14, 1.0.0 and 1.6.0, and the npm registry's
dependency list of every multer version: disk storage stores a file at
`path.join(destination, filename)` and reports that as `file.path`; its default name is 16 random
bytes in hex and its default directory `os.tmpdir()`; `multer({ dest })` is disk storage with that
directory.

Without `preservePath`, busboy reduces the client's name:

| busboy | Used by multer | What `originalname` keeps |
|---|---|---|
| 0.2.x, 0.3.x | up to 1.4.4, and every 2.0.0 pre-release | the part after the last `/`; when the name has a `/`, a `\` after it survives (`a/..\..\x` gives `..\..\x`), a separator on a Windows host |
| 1.x | 1.4.4-lts.1, 1.4.5-lts.N, 2.0.0 and later | the part after the last `/` or `\`; `.` and `..` become empty and the file is skipped |

So the raw `originalname` is taken as one segment only under a declared multer range whose lowest
version uses busboy 1.x. `^1.4.4-lts.1` is refused: it also takes 1.4.4, a release above the
pre-release `1.4.4-lts.1` that uses busboy 0.2. `path.basename` and the like follow the host's own
separators whatever multer's version, so they need no such condition.

## Limits

- The proof is about the value of the alerted argument only, not about what the call does with the
  file (a proven path can still be read and sent back).
- The multer conditions hold for a whole database; they cannot tell which instance a route uses, so
  one configuration the pack cannot read disables every proof in the database.
- A configuration module (`config.uploadPath` imported from another file) is not followed: its
  values stay unexplained.
- Code replaced at run time without source that shows it (a patched `multer`, a library loaded
  from outside the scanned source) is outside the pack's assumptions.

## Tests

Every reported path in `tests/` is marked `// proven` or `// kept`. `tests/check.py` builds one
database per suite from a copy of the files and runs both queries; the control query must report
every marked path exactly once and nothing else, the evidence query exactly the proven ones. The
suite `main` holds the proven forms and their near misses; `control` holds the sinks of the
adversarial suites under a proven configuration; each `adv-*.js` suite adds one defect, after which
nothing may be proven. Run it in the worker image:

```bash
docker run --rm -v "$PWD/rules/codeql/path-traversal-evidence-js-v0.1:/srv/pack-src:ro" \
  -e EVIDENCE_PACK=/tmp/pack --entrypoint sh security-triage-worker:latest \
  -c 'cp -r /srv/pack-src /tmp/pack && python /tmp/pack/tests/check.py'
```

Do not edit the pinned files of this pack once a profile pins them: a new evidence version needs
a new pack directory and profile.
