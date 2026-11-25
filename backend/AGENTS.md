# Backend — agent guide

FastAPI + SQLAlchemy 2 + Alembic + Celery on Python 3.12, organized by domain
after [fastapi-best-practices](https://github.com/zhanymkanov/fastapi-best-practices)
(the backend counterpart of the frontend's bulletproof-react layout). This file
is the source of truth for how code in `backend/` is structured and written.
Product context lives in `../README.md` and `../docs/architecture.md`; research status
and rules live in `../docs/research.md`.

## Commands

Run from `backend/` with [uv](https://docs.astral.sh/uv/). Python is pinned to
3.12 by `.python-version`, matching the Docker image.

| Command | Purpose |
|---|---|
| `uv run pytest` | Tests (SQLite unless `TEST_DATABASE_URL` is set) |
| `uv run pytest --cov` | Tests with branch coverage; fails below 90 % |
| `uv run ruff check . && uv run ruff format --check .` | Lint + format check |
| `uv run ruff format .` | Format |
| `uv run mypy` | Strict type check of app/, scripts/, migrations/, tests/ |
| `uv run pip-audit` | Known-vulnerability scan of installed dependencies |
| `uv run alembic revision --autogenerate -m "..."` | New migration (review it by hand) |
| `uv run alembic check` | Fails if models and migrations differ |
| `uv run python -m scripts.export_openapi ../frontend/openapi.json` | Export the API contract for the frontend |

**Before finishing:** ruff check + format check + mypy + `pytest --cov` must pass. The
authoritative run is in Docker against PostgreSQL, from the repo root:

```bash
docker compose --profile test run --build --rm test
```

## Git hooks

Husky lives at the repository root (`../package.json`, `../.husky/`); run
`npm install` there once to enable it.

- **pre-commit** — lint-staged with `lint-staged.config.mjs`: `ruff format` and
  `ruff check --fix` on staged `.py` files, then `mypy` for the project. Hooks
  check the *staged* snapshot, so stage every file a change depends on.
- **pre-push** — `pytest --cov` here and the frontend suite.

## Project structure

```
backend/
├── app/
│   ├── main.py            # create_app(): middleware, exception handlers, /api/v1 routers
│   ├── models.py          # Model registry: imports every feature's models (Alembic, tests)
│   ├── core/              # Cross-cutting infrastructure, feature-agnostic
│   │   ├── config.py      # Settings (pydantic-settings, env vars / .env)
│   │   ├── setup.py       # Middleware (CORS) and lifespan (engine disposal)
│   │   ├── logging.py     # Formatting for app.* loggers
│   │   ├── database.py    # Base (naming convention), engine, SessionDep, get_or_raise
│   │   ├── models.py      # Identity mixin (id, created_at, updated_at), JSON_VALUE
│   │   ├── schemas.py     # InputSchema, ReadSchema, BlankToNone
│   │   ├── pagination.py  # PageParamsDep, Page[T], PageResult, paginate()
│   │   ├── sorting.py     # sort_param(), Sort, apply_sort()
│   │   ├── filtering.py   # SearchQuery (?q=), apply_search(), escape_like()
│   │   ├── exceptions.py  # AppError / NotFoundError / ConflictError, ErrorResponse
│   │   └── storage.py     # Shared S3 (SeaweedFS) client
│   ├── features/          # One package per domain — see below
│   ├── scanners/          # Semgrep/CodeQL/Bandit/ESLint/Joern adapters, scan profile, source downloads
│   ├── triage/            # Pure reconciliation, evidence, priority policy, adjudication (stdlib only)
│   ├── workflows/         # Multi-feature flows: scans/ (API, execution, persistence)
│   └── workers/           # Celery app (composition); tasks live in workflows/
├── migrations/            # Alembic; versions/NNNN_description.py
├── scripts/               # One-off CLIs: init_storage, export_openapi, check_worker, scan_families
└── tests/                 # Mirrors app/: core/, features/<f>/, cross-cutting tests at the root
```

### Features

```
app/features/<feature>/
├── router.py        # Endpoints only: parse, call service/dependencies, return schemas
├── schemas.py       # Pydantic request/response models (become the OpenAPI contract)
├── models.py        # SQLAlchemy models for this domain's tables
├── service.py       # Business logic and persistence; takes a Session, no HTTP
├── dependencies.py  # Reusable Depends(): validation such as "project exists"
├── exceptions.py    # Domain errors (subclass app.core.exceptions)
└── constants.py     # Enums/limits when needed
```

Create only the modules a feature needs. Current features: `projects`
(API: create/list/get), `health` (liveness/readiness), and model-only
`sources`, `scans`, `findings`, `triage`. Their scan API lives in
`app/workflows/scans/`, which uses the same router/service/schemas layout.

The scan worker keeps Celery registration, retries and orchestration in `task.py`.
`snapshots.py` acquires and validates source archives; `analysis.py` runs scanners
and triage for one language. `results.py` defines the data passed to `persist.py`,
which owns the transaction that replaces a scan's persisted results.
The worker runs up to `SCANNER_WORKERS` independent tools per language (default 2)
and `ARTIFACT_UPLOAD_WORKERS` streamed artifact uploads (default 4). Languages
remain sequential; standalone `run_pipeline()` calls default to sequential tools.
Record concurrency settings with scan provenance when changing execution behavior.

`classification.py` and `families.py` hold the composite (multi-family) scan: the scanners
run once, one CodeQL database is created, every finding is routed to one analysis family
before anything is merged, and each family is assessed by its member profile's existing
entry point (`scan_language`, `scan_language_evidence` or, for a family that is only
detected and kept, `detection.scan_language_detection`). A finding whose family cannot be
named stays unassigned at priority U, and findings a family could not rank are held as
units at priority U (`F10_FAMILY_NOT_RANKED`), so every finding of a composite scan sits in
exactly one unit. A single-profile scan whose profile ranked nothing (a partial
`path-traversal-v0.2` run) holds its alerts the same way through `families.hold_unranked`,
called from `task.scan_snapshot`; never leave a stored finding without a unit. A new family
filters nothing until its own evidence has been evaluated.

A composite profile (`"kind": "composite"`, `profiles/multi-cwe-v0.1/`,
`profiles/multi-cwe-v0.2/`, `profiles/multi-cwe-v0.3/`, `profiles/multi-cwe-v0.4/`,
`profiles/multi-cwe-v0.5/`, `profiles/multi-cwe-v0.6/`, `profiles/multi-cwe-v0.7/` and
`profiles/multi-cwe-v0.8/`) pins its members' manifests;
`scanners/profile.py` loads it, `families.members_of` checks that it names families in `families.FAMILIES`, and
`task.scan_snapshot` runs it. `families.to_language_result`
turns a composite run into one `LanguageResult` with a part per family; `persist.py` writes
tool runs and findings per language and units per part, with `location_units.analysis_family`
and the finding's classification in `findings.evidence`. Reads select a composite scan's
units by scan alone (`service.result_filters`); a single-profile scan stores no family and
gets it from its profile on read (`service.scan_family`). `service.evidence_state` is the
one place that turns a filter record into what the evidence says: keep it separate from the
scan status and from `disposition`. The development CLI `scripts/scan_families.py` runs the
same composition without the database and compares it with single-profile scans. Plan,
invariants and status: `../docs/plans/multi-cwe.md`.

A `"kind": "detection"` profile (`profiles/sql-injection-v0.1/`, family `sql-injection`,
CWE-89) pins queries of the installed standard CodeQL pack by hash and the CWEs of each rule in
its manifest. It runs only as a member, in its own pass (`codeql-sql-injection`) on the shared
database, and `detection.keep_detected` makes one unit per reported location at the manifest's
tier, always in the review list. `multi-cwe-v0.1` must keep producing what
`tests/golden/composite/` records; `multi-cwe-v0.2` adds a member and changes nothing else.

A detection manifest with `"schema": 2` (`profiles/sql-injection-v0.2/`, member of
`multi-cwe-v0.3`) also runs Semgrep and Bandit, each as a member pass of its own on the same
source (`scanners/passes.py`: `semgrep-sql-injection`, `bandit-sql-injection`; SARIF, logs, staged
rules and raw IDs carry the pass name). Every Semgrep rule file is staged in its own folder
(`r<index>`), and `detection.canonical_rule_id` turns the reported ID back into the pinned file's
upstream rule ID, stored as `rule_id`; the raw ID stays in `raw_rule_id`. `units:
"sql-call-site-v1"` selects `detection.keep_detected_v2`: alerts of any tool become one unit only
when each reported region lies inside the same Python SQL execution call located by
`workflows/scans/sql_sites.py` (innermost call when calls nest, ASCII lines only); everything else
stays one unit per reported location **and tool**, and JavaScript/TypeScript has no locator yet.
Nothing is filtered. A failed or incomplete member pass makes the family's run partial: the
alerts of the other passes are still kept, with `run_incomplete`.
`units: "sql-call-site-v2"` (`profiles/sql-injection-v0.3/`, member of the experimental
`multi-cwe-v0.4`) adds one step: `sql_sites.locate_sql_strings` finds statements
`name = <string expression>` whose name is bound once in its scope and read only as the first
argument of one execution call, and `detection.link_decisions` joins a Bandit B608 alert on one of
that statement's string literals to the call's unit when the call holds a CodeQL or Semgrep alert
(mapping `explicit_link`, `linked_by` in the evidence, units `detection-units-v3`). Every other B608
keeps its own unit, with the reason. Keep the v1 path byte-identical: the new mode is opt-in.

`profiles/cross-site-scripting-v0.1/` (family `cross-site-scripting`, CWE-79, member of the
experimental `multi-cwe-v0.5`) is a schema-1 detection profile with a JavaScript configuration only:
its pass `codeql-cross-site-scripting` runs the seven standard queries under `Security/CWE-079/` on
the shared JavaScript database, one thread (two threads ran out of CodeQL's 2048 MB while
compiling), and `detection.keep_detected` keeps one unit per reported location. The Python run of a
four-family scan has three families. The other three families of `multi-cwe-v0.5` are those of
`multi-cwe-v0.4`, byte for byte; `tests/workflows/scans/test_xss_family.py` checks it.

`profiles/ssrf-v0.1/` (family `ssrf`, CWE-918, member of the experimental `multi-cwe-v0.6`) is a
schema-1 detection profile for Python and JavaScript/TypeScript: its pass `codeql-ssrf` runs the
server-side request forgery queries `py/full-ssrf` and `py/partial-ssrf` on the shared Python
database and `js/request-forgery` on the shared JavaScript database, one thread, and keeps one unit
per reported location. The queries were chosen by what they check, not by their CWE tag:
`js/client-side-request-forgery` is tagged CWE-918 too but is not in the profile. The family name is
short because the pass name is stored in `tool_runs.tool` (32 characters). The other four families
of `multi-cwe-v0.6` are those of `multi-cwe-v0.5`, byte for byte;
`tests/workflows/scans/test_ssrf_family.py` checks it.

`profiles/path-traversal-js-v0.1/` (family `path-traversal-js`, CWE-22, member of the experimental
`multi-cwe-v0.7`) is a schema-1 detection profile with a JavaScript configuration only: its pass
`codeql-path-traversal-js` runs the two standard queries under `Security/CWE-022/` (`js/path-injection`,
`js/zipslip`) on the shared JavaScript database, one thread, and keeps one unit per reported location.
It is a family of its own, not a second member of `path-traversal`: that family's member is the Python
safety-evidence profile, a family has one member, and two mechanisms never share filter conditions. In a
JavaScript run it is the only family that takes CWE-22; it takes no part in a Python run. The other
five families of `multi-cwe-v0.7` are those of `multi-cwe-v0.6`, byte for byte;
`tests/workflows/scans/test_path_traversal_js_family.py` checks it. `multi-cwe-v0.7` was measured once on
held-out data; keep it, and the family `path-traversal-js`, so its scans stay readable and reproducible.

A composite manifest names its composition (`scanners/profile.py`, `families.COMPOSITIONS`). Up to
`family-composition-v0.1` a family has one member. `family-composition-v0.2` (`multi-cwe-v0.8`) allows
one member per family **and language**, the languages a member's manifest configures;
`profile.check_member_scopes` refuses two members of one family for one language and names the family,
the language and both profiles. Within a language run a family still has one member, so routing,
merging and adjudication are unchanged; units, held units and records keep `COMPOSITION_VERSION`
(v0.1). `family_summaries` names the member of each run by its profile ID, not by its family.
`multi-cwe-v0.8` gives `path-traversal` (CWE-22) two members: `path-traversal-v0.2` for Python and
`profiles/path-traversal-js-v0.2/` for JavaScript/TypeScript, the queries, hashes and settings of
`path-traversal-js-v0.1` under the family `path-traversal`. Both languages have a pass named
`codeql-path-traversal`; each is its own tool run with its own SARIF. A family's filter policy is that
of the member that assessed the alert: the JavaScript member filters nothing. The scan read gives each
family run its member (`profile_id`, `profile_sha256`) and its own unit counts, and a family with a
member per language has no single `profile_id`; the report gives each candidate its `language` and
`profile_id` (`service.unit_languages`, from the tool run of its findings) and each family a row per
language. `tests/workflows/scans/test_path_traversal_languages.py` checks a Python-only, a
JavaScript-only and a mixed input against `multi-cwe-v0.7`.

`multi-cwe-v0.9` (experimental, the measured deep-review profile; the form's default from 2026-11-18 to 2026-11-20,
now `multi-cwe-v0.12`; the API's default is unchanged) is `multi-cwe-v0.8` with `profiles/path-traversal-js-v0.3/` as the
JavaScript CWE-22 member: the same two queries, plus a detection-profile **evidence pack**
(`"evidence"` in the manifest, `profile.DetectionEvidence`): `rules/codeql/path-traversal-evidence-js-v0.1`
runs after the detection pass on the same database, in the pass `codeql-evidence-path-traversal`
(kind `member-evidence`, 180 s), only when detection completed. Its results are never classified:
they reach the member as `PipelineResult.evidence_findings`, and the pass is stored as its own tool
run with its SARIF. Rule G6 (`triage/path_evidence.py`, decisions `adjudicate-v0.5`, filtered units
`F6_SERVER_CHOSEN_PATH`) filters a `js/path-injection` unit only when both passes completed, the
control query reports exactly its region, the evidence query proves it, and every other place the
control query reports in the same call (its related location) is proven too; a control result
without a call, `js/zipslip`, a span mismatch or a failed step keeps the unit with the reason.
Units, raw alerts, the Python member and every other family are those of `multi-cwe-v0.8`;
`tests/workflows/scans/test_path_evidence_rule.py` checks it. The worker image copies the pack
(`Dockerfile.worker`); `task.worst_case_seconds` adds the pass's timeout.

`multi-cwe-v0.10` (experimental, the CWE-1471 pilot) is `multi-cwe-v0.9` plus the family
`parser-differential` with `profiles/parser-differential-js-v0.1/`. That member's JavaScript config names
`codeql_query_pack` (`rules/codeql/parser-differential-js-v0.1`, every file pinned by the manifest and checked
by `load_detection_profile`), so its detection pass `codeql-parser-differential` runs the project's query
`st/cwe-1471-js/interpretation-pair` instead of a standard query. The manifest's `"crosscheck"` block
(`profile.DetectionCrosscheck`) turns on rule G7 (`triage/parser_differential.py`, decisions
`adjudicate-v0.6`, filtered units `F7_INTERPRETATIONS_AGREE`): each result describes a gate and the body
readers of the same package; G7 evaluates both on the probe set `rfc9110-media-type-v0.1` and keeps the unit
with a witness (`interpreters_disagree`), filters it when every probe agrees, and keeps it when the evaluator
cannot decide (`crosscheck_undetermined`) or the run did not complete. The structured result is stored in
`adjudication.examined.crosscheck`. `tests/triage/test_parser_differential.py` and
`tests/workflows/scans/test_parser_differential_rule.py` check it; it raised the soft limit of `run_scan` to 14 700 s (15 720 s since `multi-cwe-v0.20`).

`multi-cwe-v0.11` (experimental, the MCP SSRF study) is `multi-cwe-v0.9` with `profiles/ssrf-v0.2/` as the
CWE-918 member instead of `ssrf-v0.1`; every other member is that of v0.9, byte for byte. Its Python and
JavaScript configs name `codeql_query_pack` (`rules/codeql/ssrf-mcp-py-v0.1`, `rules/codeql/ssrf-mcp-js-v0.1`): byte
copies of the standard SSRF queries ssrf-v0.1 pins (same SHA-256) plus the project's query
`st/cwe-918-{py,js}/mcp-request-forgery`, which takes the input of an MCP tool call (FastMCP/low-level
`Server` decorators in Python; `setRequestHandler(CallToolRequestSchema, …)`, `McpServer.tool`/`registerTool` in
TypeScript) as the source and the standard SSRF sinks and sanitizers. The pass is still `codeql-ssrf` (600 s), so
the worst case equals v0.9's; alerts are detected and kept, one unit per reported location, and an alert of a
standard query and of the MCP query at the same call share a unit. `tests/workflows/scans/test_ssrf_mcp_member.py`
checks the composition; each pack's `tests/check.py` runs its synthetic suite in the worker image.

`multi-cwe-v0.12` (the standard scan mode from 2026-11-20 to 2026-11-22; then `multi-cwe-v0.18` and `multi-cwe-v0.19`,
now `multi-cwe-v0.21`) is
`multi-cwe-v0.9` with `profiles/sql-injection-v0.4/` as the CWE-89 member: the Semgrep rules, CodeQL query and `sql-call-site-v2` merge of `sql-injection-v0.3`, but no Bandit
pass for Python (`scanners: ["semgrep", "codeql"]`); its JavaScript config is v0.3's own file. The deep-review mode
until 2026-11-24 (then `multi-cwe-v0.20`, now `multi-cwe-v0.22`) was `multi-cwe-v0.13`: v0.9 with `profiles/sql-injection-v0.5/`, which is v0.3 plus `"report": "json-to-sarif-v1"` in
its Bandit block. That member pass asks Bandit for JSON (kept as `<pass>.json`, hashed in the step's `report_sha256`)
and writes the SARIF log with `app/scanners/bandit_report.py`, field by field as Bandit's own formatter, because
Bandit 1.9.4's SARIF formatter crashes (or writes another line's snippet) when an issue's code excerpt does not hold
the first line of its range. Files Bandit skipped become tool execution notifications, so the pass is `partial`.
A profile without `report` keeps Bandit's SARIF (`multi-cwe-v0.9`, the measured deep-review profile, unchanged).
The primary pipeline's Bandit adapter (`app/scanners/bandit.py`, CWE-78) reads the same key from the screening
tool's `bandit` block: `profiles/command-injection-v0.5/` is `command-injection-v0.3` plus `"report": "json-to-sarif-v1"`
(Python config only; its JavaScript config is v0.3's file). The adapter then writes `bandit.json`, checks it is not empty
(`passes.require_report`), converts it, and records `report` and `report_sha256` in the step
(`tests/scanners/test_bandit_json_primary.py`). Every composite profile up to `multi-cwe-v0.18` uses `command-injection-v0.3`.
`profiles/command-injection-v0.6/` is v0.5 plus `"partial_runs": "per-candidate-v1"` in the Python config's
`adjudication` block, the only value `profile.py` accepts. With it, `workflows/scans/analysis.py` passes
`adjudicate(..., per_candidate=True, unanalysed_files=...)`: on a partial run, the files every partial detection scanner
names in its SARIF tool execution notifications (`scanners/sarif.unanalysed_files`, also used by `compare.py`) plus the
files the Python sink locator could not parse (`_locate_sinks` now returns them); a failed step or a partial step that
names no file gives `None`, which keeps everything. `triage/adjudicate.py` then lets only G2 act, and only on a
candidate outside those files (`FILE_NOT_ANALYSED` otherwise); the record's version is
`adjudicate-v0.5-per-candidate` and its evidence ends with a `partial_run_scope` entry. Without the key nothing changes
(`tests/triage/test_partial_run_scope.py`, `tests/workflows/scans/test_partial_run_files.py`).
Every other member is v0.9's, byte for byte (`tests/workflows/scans/test_scan_modes.py`,
`tests/workflows/scans/test_bandit_json_report.py`, `tests/scanners/test_bandit_report.py`).
`profiles/command-injection-v0.7/` (experimental) is v0.6 plus `"reasons": "per-reason-v1"` in the Python config's
`adjudication` block and Semgrep evidence rules version 0.2 (`rules/semgrep/command-injection-evidence-v0.2/evidence.yaml`:
the three dead-branch rules of 0.1, byte for byte, plus `st-argv-element` and `st-argv-constant-element`, named by
`argv_element_rule` and `argv_constant_rule`; `profile.REASON_MODES` is the only accepted mode). `analysis._assess_pipeline`
then passes `adjudicate(..., per_reason=True, argv_evidence=..., argv_proofs=...)`: `triage/argv_proof.py` proves a
located `subprocess` call's argument list constant (`constant_argv_v1`) and `semgrep_confirms` checks Semgrep reported
every element of the proof, each as constant. `adjudicate._decide_per_reason` writes a ledger (`adjudication.reasons`):
one entry per alert, with its claim family, argument role, status (`refuted`, `refuted_under_assumption`, `open`,
`contradicted`, `not_checked`), the rule that refuted it or the code that keeps it; a candidate is filtered only when every
entry is refuted. Flow claims are refuted only by G1 or G3, pattern claims only by G2 or G8 (`G8_CONSTANT_ARGV`; B607 only
under assumption A1, B609 never). `examined.constant_argv` says why G8 did not act. `report.build_sarif` adds the entry of
each alert as `securityTriage.reason`. Without the key nothing changes (decisions, versions, goldens):
`tests/triage/test_per_reason.py`, `tests/triage/test_argv_proof.py`, `tests/workflows/scans/test_per_reason_scan.py`; the
rules' own cases run with `rules/semgrep/command-injection-evidence-v0.2/tests/check.py` in the worker image.
`profiles/command-injection-v0.8/` (experimental) is v0.7 plus `"constant_origin"` in the Python config's `adjudication`
block: `{"proof": "const-origin-v1", "second_source": {"tool": "joern", "version", "script": {path, sha256},
"timeout_seconds"}}`. `profile.py` accepts it only with the per-reason mode, for Python, with a proof in `ORIGIN_PROOFS`, a
tool in `SECOND_SOURCES` and a script the manifest pins. `analysis._assess_pipeline` then computes
`triage/const_origin.constant_origin_proofs` (pure, stdlib only, `const-origin-v1`: the command of a located process call
is built from constants only, through literals, `+`, `%`, f-strings, `str.format`, `str.join`, `shlex.split`, a
conditional, a list or tuple, `sys.executable`, or a name bound exactly once in an enclosing function or the module) and
`analysis._origin_evidence` hands the proven calls to `scanners/joern.run_joern_confirm` as seeds (path, first line, sink
kind). The adapter runs `joern-parse` and the pinned script `rules/joern/const-origin-v0.1/confirm.sc` in a work folder it
removes, records the step `joern-confirm` (seeds, answer and logs are scan artifacts) and returns the seeds Joern
confirmed. It never asks about a path another file of the source ends with (`ambiguous_paths`: the script matches files by
name suffix), and anything that goes wrong (Joern not in the image, a script that differs from its pin, a timeout, no
readable answer) is a failed step with nothing confirmed. `adjudicate(..., origin_evidence=..., origin_proofs=...)` adds
rule G9 (`G9_CONSTANT_ORIGIN`, decisions `adjudicate-v0.8-constant-origin`) to the ledger: a pattern reason is refuted
only when the proof holds **and** Joern confirmed the same call (B607 under assumption A1, B609 never); a proven call
Joern did not confirm is kept with `constant_origin_not_confirmed_by_second_source`, a failed step with
`evidence_step_failed`, and `examined.constant_origin` says `proven` or why the proof does not hold. G2 and G8 act
first, as in v0.7. Without the key nothing changes. Joern is optional in the worker image (`Dockerfile.worker` build
argument `JOERN_IMAGE`, `../tools/joern/README.md`): `scripts/check_worker.py` requires a profile's Joern version to equal
`tools/joern/pins.env` and an installed Joern to be that version (`joern.installed_version`), and starts the worker
without Joern, in which case G9 filters nothing. `task._language_seconds` adds both Joern steps' timeouts. Measured once
on a held-out set of 11 cases (`../docs/plans/pipeline-v2.md` section 8, `../artifacts/cwe78-heldout2/`: G9 added 5
filtered candidates to v0.7's 33, none of them a true finding); `PROFILE.md`, the configs, the script and the modules
it names are hashed by that measurement's protocol, so change behaviour only in a new profile version. Tests: `tests/triage/test_const_origin.py`,
`tests/triage/test_constant_origin_rule.py`, `tests/scanners/test_joern.py`,
`tests/workflows/scans/test_constant_origin_scan.py`; the script's own cases run with
`rules/joern/const-origin-v0.1/tests/check.py` in a worker image built with Joern.
`profiles/path-traversal-v0.4/` (experimental, single profile) is `path-traversal-v0.2` (the same Python config file,
pack and queries) plus `"adjudication": {"reasons": "per-reason-v1"}` in its manifest, which `profile.py` ignores and
`workflows/scans/reason_ledger.LEDGER_PROFILES` names. `task.scan_snapshot` runs `scan_language_evidence` as for v0.2, then
`apply_reason_ledger`: `triage/safety_ledger.apply_ledger` (pure, stdlib only, version `safety-evidence-ledger-v1`) gives
each `st/cwe-22/none` alert a ledger entry whose `flows` are its (sink, source) pairs, sources taken from the result's
`relatedLocations` and keyed by URI and full region. A flow is refuted when the evidence query no longer reports it; a
location is filtered only when every flow is refuted, so on a complete run with regions the decisions equal v0.2's
(`tests/workflows/scans/test_path_traversal_ledger.py`). A partial run keeps every location at U (`EV_KEPT_RUN_INCOMPLETE`,
`not_checked`, `run_incomplete`) instead of v0.2's held units; a location without a region or an evidence source the
baseline does not name stays at P1 (`EV_KEPT_NOT_COMPARED`, `evidence_baseline_does_not_report_this_alert`)
(`tests/triage/test_safety_ledger.py`). A flow is a CodeQL source node: every Flask `request` flow shares the import line.
`GET /scans/{id}/units/{unit_id}` gives each raw finding `sarif_run_index`/`sarif_result_index` (`router.get_unit` from
`report.sarif_positions`), so the unit sheet opens the exported result. Measured once on stored data:
`artifacts/cwe22-ledger/`, plan section 41.
`profiles/path-traversal-v0.5/` (experimental) is v0.4 with `"reasons": "per-reason-v2"`: `triage/safety_ledger_v2.py`
(`safety-evidence-ledger-v2`) runs ledger v1 unchanged (its hash is pinned by `artifacts/cwe22-ledger/replay/REPLAY.sha256`),
then keeps every location where a flow cannot be named: a baseline alert without sources (`baseline_alert_names_no_source`,
even when the evidence query is silent there, which v1 filtered: deviation D6 of plan section 41) or an evidence result
without sources (`evidence_result_names_no_source`); decision `EV_KEPT_SOURCES_UNKNOWN`, P1, location-level code
`no_refuting_evidence` so `service.evidence_state` reads "insufficient" (`tests/triage/test_safety_ledger_v2.py`).
`reason_ledger.LEDGER_PROFILES` maps each profile to its ledger. `profiles/path-traversal-js-v0.4/` (member only) is
`path-traversal-js-v0.3` plus `"adjudication": {"reasons": "per-reason-v1"}`; `reason_ledger.apply_path_evidence_reasons`
runs `triage/path_evidence_ledger.apply_path_evidence_ledger` (`path-evidence-ledger-v1`) on G6's decisions (`path_evidence.py`
stays pinned by `LOCK-G6.json`): one entry per alert with its status, G6's conditions (true, false or not evaluated),
scope (place, call, other places of the call), flows, the control and evidence results' raw IDs, the evidence message and
the proof's assumptions (`checked_by_query` or `declared`). It changes one decision: a G6-filtered unit whose call region
holds another alert of the member that is not refuted (a `js/zipslip` alert, a place the control query misses) is kept
(`another_alert_in_the_call_not_refuted`, `F6_KEPT_CALL_NOT_COVERED`). `families.scan_language_families` passes both
kinds of member through the ledger hooks (`_with_ledger` rewrites the member's units and assessments files).
`profiles/multi-cwe-v0.18/` (the standard scan mode and the form's default from 2026-11-23 to 2026-11-24) is `multi-cwe-v0.12`
with the CWE-22 members `path-traversal-v0.5` and `path-traversal-js-v0.4`; every other member is v0.12's, byte for byte, and the worst case is v0.12's
(`tests/workflows/scans/test_cwe22_ledgers_composite.py`). Plan section 42, `artifacts/cwe22-completion/`.
`profiles/multi-cwe-v0.19/` (the standard scan mode and the form's default from 2026-11-24 to 2026-11-25) is
`multi-cwe-v0.18` whose CWE-78 member is `command-injection-v0.7`; `profiles/multi-cwe-v0.20/` (the deep-review mode
from 2026-11-24 to 2026-11-25) is
`multi-cwe-v0.13` whose CWE-78 member is `command-injection-v0.8`. Every other member keeps its manifest. The new members
detect with v0.3's own settings (scanners, rules, queries, Semgrep file selection; JavaScript/TypeScript is v0.3's config
file), so the shared database, Semgrep's file selection and every other family are those of the mode each replaces.
Bandit is the one difference in detection for CWE-78 Python: it is read from its JSON report, as in v0.5, so its step can
be `partial` (naming the files it skipped) where the old member's was `completed`, and a crash of its SARIF formatter no
longer loses the run (on the development snapshot of ajenti: the same 120 alerts and 65 candidates, step `partial`).
`families.STEP_KINDS` names `joern-confirm` an evidence step of the primary member. The worst case of v0.19 is v0.18's
(13 740 s); v0.20 adds Joern's two steps to v0.13's (15 540 s). The deep mode on a worker without Joern completes, filters
nothing by G9 and decides CWE-78 as the standard mode does. The CWE-22 members of v0.20 are still v0.13's (no reason
ledger). `tests/workflows/scans/test_cwe78_members_composite.py`; acceptance on the stack and the plan for what comes
next: `../artifacts/cwe78-heldout2/integration/`, `../docs/plans/pipeline-v2.md` sections 11 and 12. Both members and the
modules they name are hashed by the held-out protocol of 2026-11-24: a behaviour change is a new member version in a
new composite, never an edit.
`profiles/command-injection-v0.9/` and `profiles/command-injection-v0.10/` (the CWE-78 members of the two scan modes
since 2026-11-25) are v0.7 and v0.8 plus one key
at the top of the Python config, `"review_scope": "review-scope-v1"` (`profile.load_profile` accepts a scope of
`REVIEW_SCOPES` for a Python config only). `workflows/scans/scope_step.scope_and_store` runs after `scan_language` has
adjudicated the run and rewrites the run's `assessments.json` when a unit moved; every caller of `scan_language` goes
through it: `task.scan_snapshot` (single profile, before `hold_unranked`), `families.scan_language_families` (primary
member) and `scripts/scan_families.py` (a member scanned alone). It calls
`triage/scoped_review.scope_review_list` (`review-scope-after-adjudication-v1`): adjudication first, scope after. A unit
still under review in test code becomes `out_of_scope` (`S1_OUTSIDE_REVIEW_SCOPE`), keeping its priority, alerts and
reason ledger; a unit an evidence rule filtered keeps its record in any file, so "filtered by evidence" counts the same
units with and without the scope. `triage/review_scope.py` is pinned by the CWE-89 measurement: call it, do not edit it.
`analysis.py` and `adjudicate.py` are untouched; a config without the key gets its result back, object for object.
`multi-cwe-v0.21` (the standard scan mode and the form's default since 2026-11-25) and `multi-cwe-v0.22` (the
deep-review mode since 2026-11-25; the owner's decision after the third test set, `../docs/plans/pipeline-v2.md`
section 15) are `multi-cwe-v0.19` and `multi-cwe-v0.20` with
these members; nothing else differs and the worst cases are theirs. The scope is a decision about files, not evidence:
never count `out_of_scope` as filtered. Their locked `COMPOSITION.md` files still call them experimental.
`multi-cwe-v0.23` and `multi-cwe-v0.24` (experimental, not scan modes) are `multi-cwe-v0.21` and `multi-cwe-v0.22` with
`sql-injection-v0.6` / `sql-injection-v0.7` as the CWE-89 member, so both families that run pattern tools leave Python
test code out of the review list. They recombine existing members and add no code
(`tests/workflows/scans/test_two_family_review_scope.py`; why only these two families: `../artifacts/multi-family/`,
`../docs/plans/pipeline-v2.md` section 16). A comparison with a tool run alone must leave the
same files out of the tool's list. `tests/triage/test_scoped_review.py`, `tests/scanners/test_priority_review_scope.py`,
`tests/workflows/scans/test_scope_step.py`, `tests/workflows/scans/test_cwe78_review_scope.py`; acceptance on development data and the per-tool tables:
`../artifacts/cwe78-scope/`, `../docs/plans/pipeline-v2.md` section 13. Measured once on the third test set
(`../artifacts/cwe78-heldout3/`, plan section 14): its protocol hashes `scoped_review.py`, `scope_step.py`, `task.py`,
`families.py`, `profile.py`, `analysis.py`, `adjudicate.py` and the four composites `multi-cwe-v0.19` to `v0.22` with
their members, so a behaviour change is a new profile version, never an edit.
`multi-cwe-v0.25` (experimental, not a scan mode) is `multi-cwe-v0.24` with `profiles/sql-injection-v0.9/` as the
CWE-89 member: the config files of `sql-injection-v0.7` (so the same units and alerts) plus an `evidence` block in the
manifest. `profile._detection_evidence` accepts an evidence pack on a schema-2 detection profile only for a rule of
`SCHEMA_2_EVIDENCE_RULES` and only for Python. The pack `rules/codeql/sql-text-evidence-py-v0.1` runs on the scan's own
Python database in the pass `codeql-evidence-sql-injection` (kind `member-evidence`, 120 s: with 180 s the worst case
would reach the soft limit), through the code path of G6 in `families.py`, which is untouched. In the merging branch of
`detection.scan_language_detection` such a member calls `triage/sql_text_evidence.adjudicate_sql_texts` (rule G10,
`G10_SQL_TEXT_NOT_DATA`, decisions `adjudicate-v0.9-sql-text`, filtered units `F8_SQL_TEXT_NOT_DATA`) and then
`scoped_review.scope_review_list`: adjudication first, the review scope after, as for a priority member. G10 filters a
unit only when the member's run and the evidence step completed, the unit holds nothing but Bandit B608 alerts,
`triage/sql_text_proof.sql_text_proof` (pure, stdlib only, `sql-value-proof-v2`) proves every alert's text with the
reason `values_not_data` (every value put into the reported text-building expression is a literal, a name bound
exactly once to one, a number or placeholder text, and the text goes straight into a call that is not a container
method or into one local name that only holds such text), the pack's control query reports exactly the proof's
expression and its evidence query reports it too. Everything else keeps the unit with its reason (`KEPT_REASONS` in
`sql_text_evidence.py`; `service._EVIDENCE_INSUFFICIENT` names them); `literals_only` and `not_executed` proofs keep
the unit, because only `values_not_data` passed the gate. A unit that also holds a CodeQL or Semgrep alert is never
G10's, so the rule has no effect in the standard mode, whose CWE-89 member runs no Bandit. A member without the block
goes through `apply_review_scope` as before, object for object. The gate, the second-source comparison and the replay
of the product proof are development data (`../artifacts/cwe89-values/`, `../artifacts/cwe89-filter/`,
`../docs/plans/pipeline-v2.md` sections 18 and 19); nothing was measured on new data. Tests:
`tests/triage/test_sql_text_proof.py`, `tests/triage/test_sql_text_evidence.py`,
`tests/workflows/scans/test_sql_text_rule.py`; the pack's own cases run with
`rules/codeql/sql-text-evidence-py-v0.1/tests/check.py` in the worker image. `profile.py`, `detection.py` and
`families.py` changed for it (an opt-in key, a call for members that name the pack, a registry entry), so the hash
manifests of earlier measurements that list them record the state at their measurement, not the current files.
`multi-cwe-v0.14` (experimental) is `multi-cwe-v0.13` plus `"review_order": "evidence-order-v1"` in the composite
manifest (`CompositeProfile.review_order`; `profile.REVIEW_ORDERS` is the only accepted value). Units, tiers, filter
decisions, run status and SARIF are v0.13's; only the default order of `GET /scans/{id}/units` changes
(`service.EVIDENCE_ORDER_PROFILES`, `service.default_order`, `ScanRead.review_order`). `order=queue|evidence` picks
the order for any scan. The evidence order is `app/triage/review_order.order_by_evidence` (pure, stdlib only) over
`app/workflows/scans/ordering.order_items` (findings' tools and `codeFlows`, `mapping_status`); it ranks every unit
the filters select, then cuts the page, and each unit of such a page carries `review_order` (place, queue place,
signals, reason). It was measured once on stored scans (`artifacts/ranking-eval/`, plan section 36) with the hash of
`review_order.py` locked; do not change its keys without a new version and a new measurement
(`tests/triage/test_review_order.py`, `tests/workflows/scans/test_review_order_scan.py`).
`multi-cwe-v0.15` and `multi-cwe-v0.16` (experimental) are `multi-cwe-v0.12` and `multi-cwe-v0.13` whose CWE-89 member
(`sql-injection-v0.6`, `sql-injection-v0.7`) declares its file scope in the Python config (plan section 38,
`artifacts/cwe89-deep-eval/SCOPE-RULE.md`). Two keys:
- `"semgrep_target_selection": "worker-controlled-v1"`: `passes.run_member_pass` applies the selection to the source
  before the member's Semgrep pass (`apply_target_selection`, a no-op when the first member already wrote the same
  file) and records `target_selection` in the step. The member pass then reads the same files alone and inside a
  composite. A member that declares none reads whatever the folder holds (deviation D1, kept for measured profiles).
  `profile.check_member_target_selections` refuses a member whose selection differs from the first member's.
- `"review_scope": "review-scope-v1"`: after the merge, `triage/review_scope.apply_review_scope` gives every unit in
  test code (`tests?/`, `testing/`, `test_*.py`, `*_test.py`, `conftest.py`) the disposition `out_of_scope` (decision
  `S1_OUTSIDE_REVIEW_SCOPE`, `review_scope` in the evidence). Keys, alerts and priority stay; the unit is stored,
  exported in `/report.sarif` (with `reviewScope` and a suppression), listed per file in the report
  (`ReportFamily.out_of_scope_files`), counted apart everywhere (`out_of_scope` in family runs, report rows and stages;
  `new_out_of_scope` in the comparison, which leaves such units out of `extra_review_items`), and never in the review
  list or the filtered list. `profile.REVIEW_SCOPES` and `review_scope.REVIEW_SCOPES` name the same scopes
  (`tests/triage/test_review_scope.py`). Migration `0009` adds the disposition to `ck_unit_assessment_disposition`.
  `tests/workflows/scans/test_review_scope_scan.py`, `tests/scanners/test_member_target_selection.py`.
`multi-cwe-v0.17` (experimental) is `multi-cwe-v0.16` with `sql-injection-v0.8`: v0.7's configs, `"units":
"sql-call-site-v3"`. `detection.keep_detected_v2(same_point=True, sources=...)` runs the v2 merge, then
`same_point_links`: a B608 alert outside a located call that v2 left alone joins the one CodeQL or Semgrep unit at the
same point, either the same expression (its start point in that unit's alert region, no located call) or the one call
its SQL text reaches (`workflows/scans/sql_points.string_consumer`: one definition, one call, no rebinding, append or
other use, same block). The unit keeps its v2 identity and region; the alert gets `explicit_link` and a `same_point`
record (locator `sql-same-point-v1`); an alert that stays alone records why. Without the flag the v2 path is unchanged
(`tests/workflows/scans/test_same_point_merge.py`). `app/triage/reconcile.py` is pinned by preregistrations: do not add
mapping methods there.
`workflows/scans/compare.py` serves `GET /scans/{scan_id}/compare/{baseline_id}`: two finished scans of one snapshot
(else `ScansNotComparable`, 409), alerts matched on tool, rule, path and region, each scan unit unchanged, merged
(a baseline unit's alerts plus new ones), new or regrouped, baseline units removed, each alert's run and result index in
`/report.sarif` (`report.build_sarif(positions=...)`), and the missing data of every step that served the family and did
not complete (`report.family_steps`; a partial step's stored SARIF is read through `compare.object_reader` for the files
its notifications name). The report gives each family row its steps (`ReportFamilyLanguage.steps`).
`tools/triage_cli.py` is the stdlib client for both (`tests/cli/test_triage_cli.py`).
The comparison's unit query must join `unit_assessments`: `service.result_filters` names the assessment's policy
version for a single-profile scan, and without the join the query crossed every unit with every assessment of that
version in the database (a 618-unit scan ran out of memory; each alert was listed once per assessment;
`tests/workflows/scans/test_compare_single_profile.py`, `test_compare_large_pair.py`). Any query that filters with
`result_filters` joins `UnitAssessment`. Alert positions come from `report.sarif_positions` (the order of
`build_sarif` without building it), a partial step's stored SARIF is read once per comparison, and a scan compared with
itself is read once. The frontend page `/scans/{id}/compare/{baseline}` shows the comparison.

`profiles/command-injection-v0.4/` (experimental, single profile) is `command-injection-v0.3` plus
a CodeQL construction-evidence pack for JavaScript/TypeScript, configured as
`adjudication.codeql_construction_evidence` (never `codeql_evidence`: G1 reads silence of its
evidence query as refutation, while this pack's evidence query reports what it proves). It runs as
the step `codeql-evidence` on the scan's own database; `analysis._construction_evidence` hands it to
rule G5 in `triage/adjudicate.py`, which filters an `exec`/`execSync` candidate only when the
control query examined exactly the located call, the evidence query proved it, no tool claims a
flow and every other alert's rule is known to be `audit`. Without that key G5 returns nothing and
the decisions keep `adjudicate-v0.3`, byte for byte; `tests/workflows/scans/test_construction_evidence_scan.py`
checks that a v0.4 scan differs from v0.3 only by G5. On the held-out set H2 (40 npm advisories,
`../experiments/evaluation/cwe78-js-ghsa-v0.4/`) G5 filtered nothing, so it is not integrated.

The JavaScript sink reader (`triage/sinks_javascript.py`) splits a located call by following quotes,
not regular-expression literals or comments, so a call whose callback holds `/"/g` cannot be taken
apart. `read_javascript_sink_output` leaves such a call out and returns it; `analysis._locate_sinks`
then marks the locator step and the scan partial, so nothing is filtered and every alert is kept
(`tests/workflows/scans/test_javascript_locator_unreadable.py`). `parse_javascript_sink_output` still
raises on such a call; use it only where losing a call silently is wrong.

The task's time limits and the broker's visibility timeout cover the largest profile
(`task.worst_case_seconds`); change them together. `multi-cwe-v0.20` needs 15 540 s (`multi-cwe-v0.10` 14 520 s): the
soft limit is 15 720 s, the hard limit 17 220 s and the visibility timeout 5 h (18 000 s,
`app/workers/celery_app.py`).

To add an analysis family: add it to `families.FAMILIES` and its profiles to
`FAMILY_OF_PROFILE`, give it a member profile, and leave it without filter conditions until
they have been evaluated for that family. Never reuse another family's filter rule.

`tests/golden/legacy/` pins what the four existing profiles produce for fixed synthetic
inputs (`tests/workflows/scans/test_legacy_golden.py`). A golden file changes only with an
intended, explained behaviour change: regenerate with `UPDATE_GOLDEN=1`, review the diff and
commit it with the change that caused it.

## Architecture rules

Enforced by `tests/test_architecture.py` and ruff (`TID252`):

1. **core → features → workflows → composition.** `app/core` never imports
   `app.features`, `app.workflows`, `app.main`, `app.models` or `app.workers`.
   Features never import `app.workflows`, `app.main`, `app.models` or `app.workers`.
2. **No cross-feature imports.** Link tables with string foreign keys
   (`ForeignKey("projects.id")`), not imports. A flow that needs several features
   (creating, running and reading scans) lives in `app/workflows/<flow>/`, which may
   import features, `app.scanners`, `app.triage` and `core`, but never the composition
   layer (`app.main`, `app.models`, `app.workers`); its Celery tasks use `shared_task`.
3. **HTTP stays in the router layer.** `service.py`, `models.py` and
   `schemas.py` never import `fastapi`/`starlette`. Services raise domain
   exceptions; `core/exceptions.py` turns them into responses.
4. **Every `features/*/models.py` is imported in `app/models.py`**, or Alembic
   autogenerate and the test schema will not see its tables.
5. **Absolute imports only** (`from app.features.projects import service`).

## Core toolkit

Use these instead of re-implementing them in a feature. Each module's docstring
shows full usage; `features/projects` is the reference implementation.

| Need | Use |
|---|---|
| Request / response models | Subclass `InputSchema` (strip, forbid extra) / `ReadSchema` (from ORM) |
| Optional text that may be blank | `Annotated[str \| None, Field(max_length=N), BlankToNone]` — **`BlankToNone` last**, or blank/None input crashes with a 500 |
| List endpoint paging | `page: PageParamsDep` → `paginate(session, stmt, page)` → `XPage.from_result(...)`, where `class XPage(Page[XRead])` |
| Sorting | `SORT_COLUMNS = {"field": Model.col}` in the service (single source) + `Annotated[Sort, Depends(sort_param(SORT_COLUMNS, default="-created_at"))]`; `apply_sort(..., tiebreaker=Model.id)` |
| Text search | `q: SearchQuery = None` + `apply_search(stmt, q, Model.a, Model.b)` (case-insensitive, wildcards escaped) |
| Load by id or 404 | `get_or_raise(session, Model, id, XNotFound)` in a dependency |
| Domain errors | Subclass `NotFoundError` / `ConflictError` / `AppError` in `exceptions.py` |

Add to `core/` only what a second feature needs or what every feature must do
the same way; one-feature helpers stay in that feature. Core code must not know
about any feature (enforced).

## Patterns

**Router** — thin; annotate with `response_model` and status codes:

```python
@router.get(
    "/{project_id}",
    response_model=ProjectRead,
    responses={404: {"model": ErrorResponse, "description": "Project not found"}},
)
def get_project(project: ProjectDep) -> Project:
    return project
```

**Dependencies** validate and load, so endpoints receive valid objects:

```python
def valid_project_id(project_id: uuid.UUID, session: SessionDep) -> Project:
    project = service.get_project(session, project_id)
    if project is None:
        raise ProjectNotFound()
    return project


ProjectDep = Annotated[Project, Depends(valid_project_id)]
```

**Service** — plain functions taking `Session` first; keyword-only options;
commit inside write operations. Return models (or `PageResult[Model]`), not dicts:

```python
def list_projects(
    session: Session, *, page: PageParams, sort: Sort, search: str | None = None
) -> PageResult[Project]:
    statement = apply_search(select(Project), search, Project.name, Project.description)
    statement = apply_sort(statement, sort, SORT_COLUMNS, tiebreaker=Project.id)
    return paginate(session, statement, page)
```

List endpoints are always sorted with a unique tiebreaker; unordered pagination
repeats or skips rows.

**Errors** — subclass `AppError`/`NotFoundError` with a class-level `detail`,
and document the status in the route with `responses={...: {"model": ErrorResponse}}`.
Never raise `HTTPException` outside routers/dependencies. Response shape is
always FastAPI's `{"detail": "..."}` (validation errors keep FastAPI's list form);
the frontend's API client relies on it.

**Endpoints are sync `def`** (SQLAlchemy sync session, run in the threadpool).
Do not mix in `async def` endpoints that call blocking code.

**Long work never runs in a request.** Scans, extraction and uploads to
processing go to Celery tasks in `app/workers/`; the API records state and returns.

## Database and migrations

- Tables use the `Identity` mixin (UUID `id`, `created_at`, `updated_at`).
- Status columns are strings with `CheckConstraint`s naming each allowed value;
  name every constraint (`ck_…`, `uq_…`).
- Children cascade on delete down project → snapshot → scan → tool_run → finding.
- Migrations are immutable once merged: add a new `NNNN_description.py`
  (`revision = "NNNN"`), never edit an old one. Autogenerate, then review:
  server defaults, constraint names and downgrade must be correct.
- `alembic check` and a downgrade → upgrade round trip run in CI.

## API contract

- Every endpoint returns a Pydantic schema (not dicts or `JSONResponse`), so
  OpenAPI describes it. Document non-2xx bodies with `responses=`.
- After any change to routes or schemas, re-export `frontend/openapi.json`
  (command above) and run `npm run gen:api` in `frontend/`. CI fails if
  `openapi.json` differs from the running API.
- Paths live under `/api/v1`; keep changes backward compatible or update the
  frontend in the same change.

## Testing

- Integration first: call endpoints through the `client` fixture; use the
  `session` fixture for database-level tests. Both share one isolated database
  (`engine` fixture): a fresh PostgreSQL schema in Docker/CI, in-memory SQLite locally.
- Keep all tests under `tests/`, grouped by feature/workflow; do not put tests
  beside implementation modules. Prefer endpoint and persistence integration
  tests over mocking services/internal methods.
- Add unit tests only for necessary pure algorithm edge cases or complex boundary
  rules that integration tests cannot cover clearly; avoid implementation-mirroring
  assertions and duplicated workflow tests.
- Test behaviour, including error bodies (`{"detail": "Project not found"}`).
- Patch external systems at the service module boundary
  (`monkeypatch.setattr(service, "get_s3_client", ...)`); use botocore `Stubber`
  for S3 call shapes. Never reach real Redis/S3 from unit tests.
- File layout mirrors `app/` (`tests/features/projects/test_router.py`).
  Basenames may repeat (pytest runs with `--import-mode=importlib`).

## Security and research rules

- Treat uploaded source as hostile: never execute it or install its
  dependencies; validate archive size, file count, path traversal and symlinks
  before extraction; call scanners with argument lists, never a shell string.
- Do not report fake scan success or synthetic findings. A missing CodeQL
  result does not prove a Semgrep finding false. Keep tool output, triage
  decisions and evaluation labels separate (see `docs/architecture.md`).
- Configuration comes from environment variables via `core/config.py`; the
  defaults are local development values only. Never log secrets.
- Log with `logging.getLogger(__name__)`; `core/logging.py` formats every
  `app.*` logger (level from `LOG_LEVEL`). Use `logger.exception` in `except`
  blocks that swallow errors, as the readiness probes do.

## Conventions

- Modules and packages `snake_case`; classes `PascalCase`; functions and
  variables `snake_case`; constants `UPPER_SNAKE_CASE`.
- Schema names: `<Entity>Create`, `<Entity>Read`, `<Entity>Page`.
- Type hints everywhere; `mypy --strict` (pydantic plugin) must pass. Tests may
  leave fixtures unannotated. Type-only imports from stub packages
  (`types-boto3`, `celery-types`) go under `if TYPE_CHECKING:` — they are dev-only.
- Annotate `@contextmanager` / `@asynccontextmanager` functions as returning
  `Generator[T]` / `AsyncGenerator[T]`; `Iterator` / `AsyncIterator` is deprecated
  (Pylance flags it).
- Don't reach into another module's imports in tests (`service.Redis`); patch
  the real object (`Redis.from_url`, `time.sleep`).
- Line length 100 (ruff).
- Pass `encoding="utf-8"` to every text-mode `open`, `read_text`, `write_text` and
  `subprocess` call (`text=True`). The default is the locale encoding, which is
  cp1252 on Windows and corrupts non-ASCII source, scanner output and reasons.
- Comments explain *why*. Docstrings on modules and non-obvious functions.

## Adding a feature (checklist)

1. `app/features/<f>/models.py` + register it in `app/models.py`.
2. Migration: `alembic revision --autogenerate`, review, `alembic check`.
3. `schemas.py`, `service.py`, `exceptions.py`, `dependencies.py`, `router.py`.
4. Include the router in `create_app()` (`app/main.py`).
5. Tests in `tests/features/<f>/`; all checks pass.
6. Re-export `frontend/openapi.json` and regenerate frontend types.
