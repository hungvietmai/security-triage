# Joern confirmation of constant commands (const-origin, version 0.1)

`confirm.sc` is the second source of rule G9 (`backend/app/triage/adjudicate.py`). The project's
proof that a located Python process call runs a command built from constants only
(`backend/app/triage/const_origin.py`) filters nothing on its own: Joern must confirm the same call
on its own code property graph.

## What it does

For each seed `[path, line, sink]` the script finds the one call of that name on that line and
answers `confirmed`, `not_confirmed` (with a reason) or `not_located`. A call is confirmed when

- its command is a literal, a list or tuple of constants, `+`, `%` or an f-string over constants,
  `shlex.split` of a constant, a conditional of two constants, `sys.executable`, or a name assigned
  exactly once to such a value in the surrounding function or at module level;
- no keyword can change what runs (the allow-list of rule G8) and `shell=` is a literal;
- and Joern's data-flow engine finds no parameter of the surrounding functions reaching the command.

It shares no code with the Python prover. The structural part repeats the same rules on another
parser, so it catches an implementation or parsing error, not a rule both sources share; the
data-flow part is a different method.

## Files

| File | Role |
|---|---|
| `confirm.sc` | The script; a profile pins it by SHA-256 |
| `tests/py/` | Synthetic calls: 27 whose command can change, 15 built from constants |
| `tests/check.py` | Runs the script on them where Joern and Python are installed |

## Known limits of version 0.1

- It does not confirm a list bound to a name, `str.format` or `str.join` (4 of the 15 constant
  cases), and its data-flow check links a parameter to a literal list in some calls (for example
  through `cwd=`). Such calls stay in the review list.
- It finds a seed's file by name: the seed's path, or any file whose name ends with `/` + that path.
  A seed in `setup.py` therefore also matches `vendor/setup.py`. Two such calls on one line make the
  seed `not_located`; but were Joern unable to read the first file, a call of the same name on the
  same line of the second would be confirmed in its place. The adapter
  (`backend/app/scanners/joern.py`, `ambiguous_paths`) closes this without changing the pinned
  script: it does not ask about a path another file of the source ends with, so those calls are kept.
  On the stored candidates no proven call sits in such a path
  (`artifacts/cwe78-const-proof/product-replay/ambiguous-paths.json`).
- Two calls of the same name that start on one line are `not_located`; neither is confirmed.
- Measured on stored candidates only (`artifacts/cwe78-const-proof/joern/REPORT-JOERN.md`): 25 of 25
  snapshots completed, 0 of 44 true or advisory-site candidates confirmed, 91 of 110 proven
  candidates confirmed.

## Check

In a worker image built with Joern (`tools/joern/README.md`):

```bash
docker compose exec worker python /srv/triage/rules/joern/const-origin-v0.1/tests/check.py
```

It fails when a call whose command can change is confirmed, or when the number of constant calls not
confirmed differs from the four above. Result on 2026-11-24: 42 cases, 11 confirmed, 4 not confirmed.

## Run

Joern v4.0.690, built from `tools/joern/`:

```bash
joern-parse <source folder> --language PYTHONSRC -o cpg.bin
joern --script confirm.sc --param cpgFile=cpg.bin --param seedsFile=seeds.json --param outFile=out.json
```

The scanned source is only parsed, never run.
