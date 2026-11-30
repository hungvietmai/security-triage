# sql-text-evidence-py-v0.2

Development pack for CWE-89 Python structural evidence. **Measured nowhere.** It is not connected to the
application or a profile, and its findings are evidence, not vulnerability alerts or a general safety claim.
It was copied from the locked v0.1 pack; v0.1 is unchanged. Dependencies remain `codeql/python-all: 7.2.6`
with the byte-identical v0.1 lock file. Pack identity is `security-triage/python-sql-text-evidence-v2`,
version `0.2.0`.

| Query | ID | Reported location and claim |
|---|---|---|
| `queries/SqlTextExamined.ql` | `st/cwe-89-py/sql-text-examined` | Control: the whole text-building expression around a literal containing the word select, insert, update or delete. |
| `queries/SqlTextNotData.ql` | `st/cwe-89-py/sql-text-not-data` | Evidence: the examined expression has proven values and a visible destination. |
| `queries/SqlCallExamined.ql` | `st/cwe-89-py/sql-call-examined` | Control: an execution call with an explicit SQL argument, even without an SQL word. |
| `queries/SqlCallNotData.ql` | `st/cwe-89-py/sql-call-not-data` | Evidence: that call has proven SQL arguments after at most one text wrapper. |

A location absent from the corresponding control query has not been examined. The two original query IDs
are unchanged. Call queries select the call, including for multiline arguments; text queries select the
text expression.

`SqlText.qll` writes structural failure (`defect`, `unprovenAt`, `unproven`) positively and recursively,
then negates it at the evidence boundary (`provenText`, `provenSqlCall`). Unknown forms are base defects;
cycles in assignment definitions and calls beyond the depth limit also fail explicitly. There is no
inference from the absence of data flow.

The value rules retain literals, string concatenation, f-strings without dynamic format specifications,
literal percent/format templates, numeric percent slots (excluding `%c`), unshadowed builtin `int`, `float`,
`len`, `str`/`repr` of those numeric conversions, literal repetition and literal-separator joins. Existing
collection join restrictions are retained: a named collection has one plain definition and one read.
Conditional expressions require both arms; their condition contributes no value to the proof.

The extensions are:

- Source helper results use the pinned library's data-flow dispatch, imported explicitly as
  `semmle.python.dataflow.new.internal.DataFlowDispatch` and called through `Dispatch::resolveCall` on
  the call expression's flow node. Resolution must be nonempty; every resolved function must have an
  extracted source file through `getLocation().getFile()` and explicit valued returns. Every return
  value and every call inside the body must satisfy the proof. A missing/bare return or unresolved call
  fails; if several targets resolve, any unproven target makes the call unproven. At most two helper
  invocations may be traversed on any path; ordinary expression and variable dependencies do not spend
  this budget.
- All parameter reads inside a helper must occur under a numeric percent slot or builtin `int`, `float`
  or `len` conversion. Passing a parameter through, even when a caller supplies a literal, fails. Parameter
  conditions also fail unless converted numerically. No argument substitution or trust in annotations.
- Helper dispatch accepts only `CallTypePlainFunction` through a name, or `CallTypeNormalMethod`,
  `CallTypeClassMethod` and `CallTypeStaticMethod` through the current method's first parameter named
  `self` or `cls`. Class construction, callable instances (`__call__`) and all other call types fail,
  including callable instances accessed through `self`.
  Every resolved method must be in a class, and no other class in the database may define a method with
  that name, even an unrelated class. Other attribute call results, including `self.attr`, fail. The
  established v0.1 format/join operations are still handled by their own structural rules.
- A local name can have several definitions when all definitions bind proven values by plain assignment
  (including annotated assignments). Every branch participates. Single-definition module constants retain
  v0.1 behavior; multiple module definitions fail. Augmented assignments, deletion, method mutation,
  item/attribute stores, imports, parameters, `with`, `except`, and unsupported target forms fail. A simple
  loop target over a nonempty literal list/tuple is allowed only when every element is an immutable literal;
  other loop targets fail.
- Flat tuple unpacking from a resolved helper call requires every return to be a tuple literal of the
  target's length and every element in every tuple to be proven. Thus each target gets its matching
  element's proof; mixed lengths, a non-tuple return, any unproven element, nested/starred targets and
  starred return elements fail. This covers the synthetic calibre `custom_table_names` shape.

The call controls recognize `execute`, `executemany`, `executescript`, `raw`, `extra`, `RawSQL`, `text`,
`read_sql`, `read_sql_query`, `sql`, `query`, `_query` and `_update`, as simple or attribute callee names.
They inspect the first positional argument and explicit `sql`, `query`, `statement`, `operation` keywords.
If several SQL arguments are present, all must pass. Starred arguments fail evidence; a call without any
such argument is outside control coverage. Exactly one `text(...)` or `sqlalchemy.text(...)` layer may be
unwrapped. Other wrappers and deeper wrappers are unproven.

Text evidence retains v0.1's destination rules: direct arguments of noncontainer calls, or local holders
whose reads are all such call arguments. Returning, storing or mutating the text fails. The old
`held_by_one_name` expression retains its original `proven` mark and its established holder treatment of
`+=`; the new execution-call query rejects that augmented name. For execution evidence, a named SQL
argument must have only supported proven definitions and every read must be a visible noncontainer call
argument, so augmented and returned SQL names are not execution evidence.

Synthetic fixtures are in `tests/py/`; **never run them**. `tests/check.py` only asks CodeQL to extract their
source. All 33 v0.1 text marks are retained: **no v0.1 case changed mark**. The original fixture's executable
syntax is identical; comments add independent call expectations, including calls with no SQL word.
`tests/py/v2_cases.py` adds helper, depth, recursion, multi-definition, conditional, tuple, method dispatch,
resolution, definition-kind, execution API, wrapper and gate-2 cases.

Marks are independent for the two query pairs: `proven` / `kept` for text expressions, `call-proven` /
`call-kept` for execution calls. Marks belong on each selected node's starting line and may share a comment.
The checker runs all four queries, requires each marked control location, rejects evidence on kept cases,
and rejects every result on a line without that pair's mark. Split nested calls across lines when their
expectations differ. The checker returns 1 on an expectation mismatch and a nonzero status on a CodeQL
command failure. An optional second argument writes regions as JSON.

Run offline from the repository root with the preexisting worker image (CodeQL 2.27.1 at
`/opt/codeql/codeql`). Only this pack is mounted, read-only; the worker copies it before compiling. No
research pair or other repository source is mounted. This one-line command works in PowerShell:

```powershell
docker run --rm --network none --pull never -v "${PWD}/rules/codeql/sql-text-evidence-py-v0.2:/srv/pack-src:ro" --entrypoint sh security-triage-worker:latest -c 'cp -r /srv/pack-src /tmp/pack && PATH=/opt/codeql:$PATH python /tmp/pack/tests/check.py /tmp/pack'
```

The caller's worker check compiled the pack but reported an incorrect proof for the callable instance at
`v2_cases.py:283`. Fix2 restricts every resolved call type as described above, retains that line's
`kept call-kept` marks, and adds a callable instance accessed through `self` with the same expectations.

Fix2 local validation on 2026-11-28: `python -` passed in-memory AST parsing of the checker and both
synthetic fixtures, the original fixture AST and text-mark comparisons with v0.1, and the byte-identical
lock comparison. Synthetic fixtures were not executed. The offline Docker command above failed with
permission denied connecting to `docker_engine`; no local CodeQL executable is on PATH.
**Fix2 has not been compiled or checked here; its four-query results remain unverified.**

## Measurement

- **First measurement:** gate 4 of `artifacts/cwe89-r1/g4/`, on 120 never-used repositories, together with
  `classify_origins_v2_3.py`, `g4/pyright_types.py` and `g4/combine.py`.
- **Result:** 41 of 185 CWE-89 units moved, all labelled false alarms. The review list still held more false alarms
  than Bandit or Semgrep alone (98 against 83 and 78), so the rule is not integrated.
- **Pinned:** the measurement's hash manifests (`FREEZE-G4b.sha256`, `measure/AS-RUN.sha256`) name these files. A
  behaviour change needs a new directory.
- **Measured again, unchanged:** gate 5 of `artifacts/cwe89-r1/g5/`, on 160 further never-used repositories, with a
  review list of Bandit and CodeQL units only. 16 of 168 units moved, all labelled false alarms. The frozen verdict
  was a pass against Bandit only (48 false alarms in the review list against Bandit's 54); not integrated.
- **In the application (29/11):** pinned by `profiles/sql-injection-v0.10/profile.json` (rule L1 of
  `multi-cwe-v0.31`) and copied into the worker image. `.gitattributes` keeps these files' CRLF bytes, the bytes
  the measurement hashed. This README is not pinned.

