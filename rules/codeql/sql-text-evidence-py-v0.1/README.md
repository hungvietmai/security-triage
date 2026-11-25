# sql-text-evidence-py-v0.1

CodeQL evidence pack of the CWE-89 member `sql-injection-v0.9` (profile `multi-cwe-v0.25`) for Python. It is the
second source of rule G10 (`backend/app/triage/sql_text_evidence.py`): the first is the Python proof
`backend/app/triage/sql_text_proof.py`. Its results are evidence, never alerts.

| Query | ID | What it reports |
|---|---|---|
| `queries/SqlTextExamined.ql` | `st/cwe-89-py/sql-text-examined` | **Control.** Every whole text-building expression around a string literal that reads like SQL (holds `select`, `insert`, `update` or `delete` as a word). A place this query does not report was not examined. |
| `queries/SqlTextNotData.ql` | `st/cwe-89-py/sql-text-not-data` | **Evidence.** Those expressions it proves hold no data and go only where the rules can see. |

`SqlText.qll` states the claim in two halves, on CodeQL's own syntax tree and variable resolution:

- **the values:** every value put into the text is a literal, a name with exactly one definition (a plain
  assignment to such a value, never a parameter, never in a definition cycle), a number (`%d`-style conversions,
  `int()`, `float()`, `len()` with the builtin names undefined in the module), or placeholder text (a literal
  repeated, `"sep".join` over literals). `%c`, `{x:d}`, attributes, subscripts and any other call are not proven;
- **where the text goes:** straight into a call that is not a container method (`append`, `extend`, `add`, …, or
  a method of a name bound to a collection), or into one local variable whose every definition is such a proven
  text and whose every read is an argument of such a call. A text that is returned, stored in an attribute or a
  container, or changed by a method is not proven.

The proof is written as "unproven" (positive recursion, negated once), so a form the rules do not name is never
proven by omission.

`tests/check.py` builds a database from `tests/py/cases.py` in the worker image and compares both queries with
the marks of each case (`proven`, `kept`); a result on an unmarked line fails. The cases are only extracted,
never run.

Measured on development data only (`artifacts/cwe89-filter/`): on three stored snapshots the evidence query
confirmed every unit the Python proof proves (89 of 89) and proved no unit the Python proof rejects. The pack
depends on `codeql/python-all` 7.2.6, the version of the pinned bundle; the lock file lists the bundle's
versions of its dependencies. Do not edit: a change needs a new directory and profile.
