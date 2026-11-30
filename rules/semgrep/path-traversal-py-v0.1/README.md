# Semgrep path traversal rules for Python (CWE-22), unchanged upstream copies

Detection rules of the `path-traversal` family for Python, used by the experimental profile
[`path-traversal-v0.6`](../../../profiles/path-traversal-v0.6/DETECTION.md) inside the experimental
composite profile `multi-cwe-v0.29`. Design: [`docs/plans/pipeline-py.md`](../../../docs/plans/pipeline-py.md).

- **Source:** [semgrep/semgrep-rules](https://github.com/semgrep/semgrep-rules) at commit
  `a84ff9cc2453ca91d581380de4b8b3f272f6f4be`, the commit the project already vendors (see
  [`../sql-injection-v0.1/README.md`](../sql-injection-v0.1/README.md)).
- **Licence:** "Semgrep Rules License v1.0", copied unchanged to [LICENSE](LICENSE). The files under
  `upstream/` keep their upstream paths, authoring metadata and rule IDs.
- **Unchanged:** every file under `upstream/` is byte-identical to the upstream file at that commit.
- **Selection, written and hashed before any rule was run** (`artifacts/py-families/SELECTION-RULES.md`,
  2026-11-27T07:08:12Z): every rule file under `python/` that is not a test fixture, in which every rule
  lists `python` among its `languages` and at least one rule's `metadata.cwe` names CWE-22. That gives
  5 files:

  | File | Rule | Kind (upstream `subcategory`) |
  |---|---|---|
  | `python/django/security/injection/path-traversal/path-traversal-file-name.yaml` | `path-traversal-file-name` | vuln |
  | `python/django/security/injection/path-traversal/path-traversal-join.yaml` | `path-traversal-join` | audit |
  | `python/django/security/injection/path-traversal/path-traversal-open.yaml` | `path-traversal-open` | vuln |
  | `python/django/security/injection/request-data-fileresponse.yaml` | `request-data-fileresponse` | vuln |
  | `python/flask/security/injection/path-traversal-open.yaml` | `path-traversal-open` | audit |

  Two files define a rule with the short ID `path-traversal-open`. The member pass stages each file in a
  folder of its own, so the canonical rule IDs differ by upstream path.
- **Checked:** the pinned Semgrep CE 1.178.0 loaded all five rules in an offline scan of synthetic code
  (`artifacts/py-families/probe/`). `semgrep scan --validate` was not run: it needs the network.
- **Not measured.** Nothing here has been run on labelled or real code for this project.

Do not edit these files. A different selection needs a new pack directory and profile.
