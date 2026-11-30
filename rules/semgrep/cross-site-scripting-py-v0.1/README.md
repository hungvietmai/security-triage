# Semgrep cross-site scripting rules for Python (CWE-79), unchanged upstream copies

Detection rules of the `cross-site-scripting` family for Python, used by the experimental profile
[`cross-site-scripting-py-v0.1`](../../../profiles/cross-site-scripting-py-v0.1/DETECTION.md) inside the
experimental composite profile `multi-cwe-v0.29`. Design:
[`docs/plans/pipeline-py.md`](../../../docs/plans/pipeline-py.md).

- **Source:** [semgrep/semgrep-rules](https://github.com/semgrep/semgrep-rules) at commit
  `a84ff9cc2453ca91d581380de4b8b3f272f6f4be`, the commit the project already vendors (see
  [`../sql-injection-v0.1/README.md`](../sql-injection-v0.1/README.md)).
- **Licence:** "Semgrep Rules License v1.0", copied unchanged to [LICENSE](LICENSE). The files under
  `upstream/` keep their upstream paths, authoring metadata and rule IDs.
- **Unchanged:** every file under `upstream/` is byte-identical to the upstream file at that commit.
- **Selection, written and hashed before any rule was run** (`artifacts/py-families/SELECTION-RULES.md`,
  2026-11-27T07:08:12Z): every rule file under `python/` that is not a test fixture, in which every rule
  lists `python` among its `languages` and at least one rule's `metadata.cwe` names CWE-79. That gives
  23 files: 6 taint rules and 17 pattern rules; by the upstream `subcategory`, 15 are `audit` rules and
  8 are `vuln` rules.
- **Left out by the language condition (7 files):** the rules that read template files with the `regex`
  or `generic` language (`template-autoescape-off`, `template-blocktranslate-no-escape`,
  `template-translate-as-no-escape`, `template-var-unescaped-with-safeseq` under Django;
  `template-autoescape-off`, `template-unescaped-with-safe`, `template-unquoted-attribute-var` under
  Flask). The member is the Python member: its locator reads Python source only.
- **Same short ID in two files:** `python/django/security/injection/raw-html-format.yaml` and
  `python/flask/security/injection/raw-html-concat.yaml` both define `raw-html-format`. The member pass
  stages each file in a folder of its own, so the canonical rule IDs differ by upstream path.
- **Checked:** the pinned Semgrep CE 1.178.0 loaded all 23 rules in an offline scan of synthetic code
  (`artifacts/py-families/probe/`). `semgrep scan --validate` was not run: it needs the network.
- **Not measured.** Nothing here has been run on labelled or real code for this project.

Do not edit these files. A different selection needs a new pack directory and profile.
