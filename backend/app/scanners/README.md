# Scanner integration

Subprocess adapters and source acquisition shared by the Celery worker
(`app/workflows/scans/`) and the experiment CLI (`experiments/run_pilot.py`).
Changes here change both; CI's `scan-parity` job requires them to agree.

| Module | Role |
|---|---|
| `sources.py` | Server-built npm/GitHub download URLs; npm registry integrity check |
| `acquisition.py` | Bounded archive extraction: 50 MiB download, 200 MiB unpacked, 20,000 entries; rejects traversal and outward symlinks, skips symlinks inside the archive |
| `semgrep.py`, `codeql.py`, `process.py` | Scanner adapters; each command runs with an argument list and a timeout in its own process group, with logs preserved. `codeql.run_codeql_evidence` runs pinned safety-evidence queries on the database the scan already created (the adjudication step) |
| `bandit.py`, `eslint.py` | Screening adapters for profiles that add them. Both run from pinned worker configuration (`tools/bandit`, `tools/eslint`) and never load configuration, plugins or a formatter from the scanned source. ESLint paths are made relative to the source root; a file it cannot parse makes its run partial |
| `pipeline.py` | Runs the configured tools for one language, optionally in parallel, preserving configured order; rejects a scanner whose version differs from the configuration |
| `sarif.py` | Strict SARIF 2.1.0 parsing; malformed arrays fail, runs without results are partial |
| `sarif_reader.py` | Reader v2 of a log's statements about its own run, selected by the optional language-config key `"sarif_reader": "sarif-reader-v2"` (see below); without the key `sarif.py` alone reads the log |
| `profile.py` | Loads a scan profile (`profiles/<id>/profile.json`) and verifies the SHA-256 of every file it names. Priority profiles pin rules, rule claims, a policy and the configuration of any screening tool (Bandit, ESLint) their language configs add; `safety-evidence` profiles pin a CodeQL query pack with a baseline and an evidence query |
| `provenance.py` | Artifact hashing helpers; `pinned_file` resolves a configured `{path, sha256}` file inside the repository |

Rules:

- Use an argument list, never shell interpolation of paths.
- Never execute scanned source or install its dependencies.
- Preserve raw SARIF, logs, tool/rule versions, the source snapshot and partial failures;
  a failed or timed-out tool is never reported as zero findings.
- Keep tool agreement, triage priority and evaluation labels separate.
- Check the CodeQL terms for the intended repositories and deployment before distributing its CLI.

## Semgrep target selection

A language configuration may set `semgrep_target_selection` (profile `command-injection-v0.3`
uses `worker-controlled-v1`). `control_semgrep_targets` in `semgrep.py` then removes every
`.semgrepignore` from the extracted source and writes one at its root that ignores only
`node_modules/`. Without it Semgrep skips `build/`, `dist/`, `test/` and similar folders by
default, and a `.semgrepignore` shipped inside the scanned source can hide files from the
detection rules, the sink locator and the evidence rules. Profiles without the setting keep
Semgrep's default selection, but `remove_source_ignore_files` still deletes every
`.semgrepignore` the scanned source ships, so the source cannot add exclusions of its own.

## SARIF reader

`sarif.sarif_findings` (reader v1) decides a step's completeness from tool *execution*
notifications, `executionSuccessful` and the presence of `results`, and keeps nothing of what it
read. A language configuration may name `"sarif_reader": "sarif-reader-v2"` (`profile.py` refuses
any other name; no stored profile names one). The results are still read by `sarif_findings`;
`sarif_reader.read_run` then reads the invocation again and its answer replaces the flag:

- both notification arrays count (Bandit's own SARIF formatter reports skipped files as
  configuration notifications, which v1 never reads);
- a level that is absent comes from the override, then the descriptor's default, then `warning`;
- every notification is operational, file coverage or an analysis error, by tool, descriptor
  and level; a warning or an error the table does not know is an analysis error;
- an analysis error fails a file only through a structured `locations` entry. One without a
  location keeps the run incomplete with its files unknown; the path Semgrep writes into the
  message text is recorded (`message_path`) and decides nothing about the run or its named files;
- `unanalysed_files` names files only when every failure of the log is located below the
  source root, else none (which callers read as "unknown");
- the step record gets `sarif_run`: the notification counts by class, each error, the failed
  files and the coverage evidence. `FileCoverage.state` has three answers, `analysed`, `failed`
  and `unknown`: a file no error names is `unknown` unless the tool gave positive evidence
  (Bandit `properties.metrics`, ESLint `artifacts`, CodeQL's extracted-files diagnostic; Semgrep
  gives none);
- Semgrep stops running rules on a file after `--timeout-threshold` rule timeouts (default 3; the
  adapters pass none) and its SARIF says so nowhere: it holds one `Timeout` warning per rule and
  file, path and rule in the message text. A file with that many timeouts is `failed` in the
  coverage record (`FileCoverage.skipped`, rule `semgrep-timeout-skip-v1`, threshold in
  `sarif_run.semgrep_timeouts`); `FileCoverage.rules_failed` and `rule_state` give the rule
  level (a rule that timed out on a file failed there; any other rule of that file is `unknown`).
  These names come from message text and never reach `unanalysed_files` or the run's state. An
  exit code of 0 and `executionSuccessful: true` are no evidence that a file or a rule was analysed.

The reader changes no rule about what a partial run keeps. Every Semgrep notification in stored
logs (syntax error, lexical error, timeout) is an analysis error of one file without a location,
so those steps are partial under both readers. Inventory and replay:
`artifacts/post-h7-improvement/K-SARIF/`.
