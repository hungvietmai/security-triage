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
│   │   ├── exceptions.py  # AppError / NotFoundError / ConflictError, ErrorResponse; JSON 503/500
│   │   ├── storage.py     # Shared S3 (SeaweedFS) client
│   │   └── worker_registry.py  # Live scan workers and their tools, through Redis (TTL records)
│   ├── features/          # One package per domain — see below
│   ├── scanners/          # Semgrep/CodeQL/Bandit/ESLint/Joern adapters, scan profile, source downloads
│   ├── triage/            # Pure reconciliation, evidence, priority policy, adjudication (stdlib only)
│   ├── workflows/         # Multi-feature flows: scans/ (API, execution, persistence)
│   └── workers/           # Celery app (composition); tasks live in workflows/
├── migrations/            # Alembic; versions/NNNN_description.py
├── scripts/               # One-off CLIs: init_storage, export_openapi, check_worker, scan_families,
│                          #   check_integrity, protect_project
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
`sources`, `scans`, `findings`, `triage`, `reviews`, `storage` (the deletion outbox). Their scan API lives in
`app/workflows/scans/`, which uses the same router/service/schemas layout.

Since 2026-12-14 (branch `feat/app-completion`, plan `docs/plans/app-completion.md`) the workflow also has
one router/service/schemas set per capability, beside `policy_router.py`. None of them is on the scan's
write path.

- **Lists across scans** (`listing_*`, `aggregate.py`): `GET /scans`, `/projects/{id}/scans`,
  `/scan-profiles`, `/projects/{id}/snapshots`, `/overview`, `/units`.
  - `aggregate.py` is the only place that counts units of many scans. It applies `result_filters`'s
    version rule and `_count_bucket` per scan in one query (`results_condition`), so a list, the overview
    and the scan page always agree.
  - Only `completed` and `partial` scans have results. The `latest` scope is the newest scan with a
    result per (snapshot, profile); `profile` is `coalesce(config.profile_id, config.profile)`.
  - Never sum several scans of one snapshot and profile.
  - Never merge units of different profiles: no mapping between them is reliable yet. `/overview` and
    `/units` take `profile`, repeatable (`listing_router.CountedProfiles`, at most `PROFILES_MAX` names of
    80 characters; `aggregate.result_scans(profiles=)` filters `PROFILE IN (…)`). One name is the
    single-profile form; several name a set (the frontend sends the standard profiles for "all standard
    configurations"), each counted on its own and then added up, a name given twice once; omitted, every
    profile, scans without a profile included (a set never includes them). `/overview` echoes the set in
    `profiles` (sorted; null = every profile) and `profile` (the one name, else null), and always returns
    `by_profile` (each profile's scans by state, `result_scans`, `snapshots_with_result`, units, verdicts;
    complete whatever the filter, so a client can count the profiles it hides) and `spans_profiles`
    (the selected results come from more than one profile), so a client never has to present a sum over
    profiles as distinct locations. `listing_service._totals` builds both from the same scans, so each
    entry equals `/overview?profile=` and a set's counts are the sums of its entries, except
    `snapshots_with_result` (distinct snapshots); group by profile in Python or over a subquery
    (`_scan_states`), never `GROUP BY` the JSON `PROFILE` expression itself: its key is a bound parameter,
    which PostgreSQL may refuse (avoided, not verified there).
  - A `profile` (any name of a set) that is neither in `settings.scan_profiles` nor used by a stored scan
    answers 404 (`ScanProfileNotFound`, detail `Scan profile not found`), not zeros. `/scans?profile=`
    stays a plain single-profile filter (unknown: empty page).
  - Tests: `tests/workflows/scans/test_listing_api.py`, `test_profile_statistics_api.py` (fixtures in
    `seed.py`).
- **Review sheet** (`review_*`, `features/reviews`, migration `0012`): verdicts are appended to
  `unit_reviews`, keyed by `(scan_id, unit_key)`, and the newest is current. Nothing the analysis computes
  may read the table: no filter, list, priority, report, SARIF or evaluator. A test asserts that a verdict
  changes no answer of `/scans/{id}`, `/units`, `/report` or `/report.sarif`. Tests:
  `test_review_sheet_api.py`.
- **Uploads** (`upload_*`, migration `0013`): `POST /projects/{id}/snapshots`.
  - `upload_archive.py` checks a ZIP and streams it into the snapshot format (gzip tar under `upload/`)
    without extracting to disk. It refuses absolute or `..` paths, control characters, encrypted members,
    unsupported compression, duplicates, file/folder clashes, more than `MAX_FILES`, more than
    `MAX_UNPACKED` (declared, and counted while reading), and members longer or shorter than declared.
    It skips symlinks.
  - The tar is deterministic, so the same files dedupe by SHA-256.
  - `prepare_snapshot` and the pinned `acquisition.unpack` read the result unchanged.
  - `ScanCreate.source` has the kind `snapshot`.
  - Tests: `test_upload_api.py`, including upload, scan and units with the fake pipeline.
- **Terms** (`terms.py`): routers serve "lọc" where stored text says "gạn". This happens at the read
  boundary only.
  - Skipped: quoted code and tool output (`QUOTED_KEYS`), SARIF tool results, and stored artifacts.
  - Analysis modules, some of them pinned, and stored records keep "gạn".
  - The composite goldens were regenerated for this change only; the plan records the machine check.
- **Data management** (`workflows/data_lifecycle/`, `core/lifecycle.py`, `features/storage`, migration
  `0014`, 2026-12-15): archive, trash, restore and permanent deletion (`purge`) of projects, snapshots
  and scans; nothing else can be deleted (no route touches a single unit, finding or alert:
  `test_no_alert_deletion.py`).
  - States live on the record acted on only (`Lifecycle` mixin: `archived_at`, `trashed_at`); a
    record is shown when it and everything holding it is active. **Every list or count across scans
    must filter through `data_lifecycle/visibility.py`** (`scans_shown`, `snapshots_shown`,
    `projects_shown`; `include_archived` adds archived records; a list scoped to one project ignores
    that project's own state). One request acts on holders first (`service.holders_first`):
    a record trashed together with its holder gets no `trashed_at` of its own (it comes back with
    the holder), and a record restored together with its holder is assessed after the holder came
    back (`actions._assess_all`, also for the preview). Today: `aggregate.scan_rows_statement` (so `result_scans`,
    `list_scans`, every unit and verdict count), `listing_service.overview` (project and snapshot
    counts, `_scan_states` for `scans` and `by_profile`), `is_known_profile` (scoped to `project_id`
    as `scan_profiles` is), `list_snapshots`,
    `snapshot_items`, `scan_profiles`, and `features/projects/service.list_projects` (own columns
    through `core.lifecycle.shown`).
  - Protection (`projects.protection`: `research` set by migration 0014 and afterwards only by the
    operator command `scripts/protect_project.py --research <id> --reason …`, never by a route;
    `user` through `PUT /projects/{id}/protection`, whose removal needs `confirm_removal: true`)
    refuses trash and purge for the project and everything in it;
    archive stays allowed. Queued or running scans refuse trash and purge. `guard.py` refuses new
    scans, uploads, retries and verdicts for records put away, under a shared row lock against the
    trash's exclusive one, reading every row again under that lock (`populate_existing`); a record
    deleted permanently meanwhile answers 404 (`RecordGone`), and an upload removes the archive it
    stored when anything fails before its snapshot row is committed
    (`tests/workflows/data_lifecycle/test_deleted_during_request.py`, `test_locked_reads.py`).
  - Purge deletes rows in one transaction and records the objects to remove in `storage_deletions`
    (the scan folder `scans/<id>/` as a prefix, unshared snapshot archives) in the same
    transaction; `outbox.drain` removes them after the commit (and the API retries every
    `STORAGE_DRAIN_INTERVAL_SECONDS`); `queue.py` takes deleted scans' messages off the Celery list.
    A worker checks its claim before each upload, but an upload that passed the check just before
    a cancel can land after the purge: the folder of a scan a worker held within
    `STORAGE_RESWEEP_SECONDS` is recorded a second time with `not_before` (migration `0015`), which
    `drain` skips until due and `check_integrity` reports as a note. The worker itself stops at the
    next tool, language or upload once `LeaseKeeper.lost` is set (`task._until_lost`,
    `FencedStorage.ensure_held`), so it neither runs its scanners on nor holds the queue message
    (`tests/workflows/data_lifecycle/test_late_uploads.py`, `test_lifecycle.py`).
  - `scripts/check_integrity.py` (`integrity.py`) checks rows, objects, queue messages and pending
    removals and changes nothing. `--retry-pending` only drains the due outbox rows;
    `--delete-orphans` lists the objects no row names and the waiting messages of missing scans,
    and deletes them only with `--yes` or "yes" at a terminal (re-checked before each deletion).
    The old `--repair` is refused with a pointer to both.
  - `features/projects/service.create_project` refuses (409, `ProjectNameHeld`) the name of an
    archived or trashed project (case-folded, NFC, compared in Python since SQLite's `lower()` is
    ASCII-only): research scripts find their project with `GET /projects?q=` and would otherwise
    silently create an unprotected duplicate (`tests/features/projects/test_name_held.py`).
  - Tests: `tests/workflows/data_lifecycle/` (fakes for S3 and Redis in `support.py`),
    `tests/test_migration_0014.py`, `tests/test_migration_0015.py`,
    `tests/features/projects/test_name_held.py`.
- **Policy 404s:** `ScanWithoutPolicy` (the profile names no safety policy) and `DossierNotFound` (a unit
  without a dossier) replace the misleading "Location unit not found".

The scan worker keeps Celery registration, retries and orchestration in `task.py`.
`lifecycle.py` owns everything around the analysis that decides how a scan ends (audit E, D1/D3):
the five terminal states are never merged (`completed`, `partial`, `failed`, `interrupted`,
`cancelled`; migration `0011`). `persist.claim_scan` gives each execution attempt a claim token, and
every write of that attempt checks it in the same statement (`persist.owns`): the lease renewal
(`LeaseKeeper`, every `SCAN_HEARTBEAT_SECONDS`), artifact uploads (`FencedStorage` wraps the S3 client
passed to `scan_snapshot`), the result (`persist_scan_result(claim=...)` locks the row first) and a
failure (`end_scan`/`mark_scan_failed(claim=...)`). A process that lost its scan (cancelled,
interrupted, claimed again) therefore writes nothing (`execute_scan` returns `"discarded"`).
`reconcile` interrupts a running scan whose lease ran out (`SCAN_LEASE_SECONDS`) or that a worker
node held before it started again (`on_worker_start`, from Celery's `worker_ready` in
`app.workers.celery_app`, which also removes stale `scan-*` work folders), and fails a queued scan
when no worker was seen for `SCAN_QUEUE_WORKER_GRACE_SECONDS` or after `SCAN_QUEUE_TIMEOUT_SECONDS`;
the API runs it every `SCAN_RECONCILE_INTERVAL_SECONDS` (`start_api_reconciler` in `app.main`), so
the bounds hold when no worker comes back. The processing time limit (`SCAN_TIME_LIMIT_SECONDS`,
default the computed soft limit) ends a scan `interrupted`; Celery writes the sender's limit into the
task message, so the setting must be given to the API (the sender) as well as to the worker, or the
worker keeps enforcing the default. An infrastructure retry extends the
lease over its countdown. `enqueue` fails a scan whose message cannot reach Redis and answers 503
(`QueueUnavailable`), after at most `SCAN_ENQUEUE_TIMEOUT_SECONDS` (4 s) of waiting for the broker; `POST /scans/{id}/cancel` and `POST /scans/{id}/retry` (a new scan with
`retry_of`, at most one per scan, `uq_scan_retry_of`) live in the router. The worker's main process
uses an unpooled engine (`NullPool`) so no connection is shared with its forked pool. Workers
publish a record with a TTL of 30 s in Redis, renewed every 10 s (`app.core.worker_registry`, tools from
`scripts.check_worker`); `/health/ready` reports `worker` and each tool, and answers 503 only for the
API's own dependencies. Tests: `tests/workflows/scans/test_lifecycle.py`,
`tests/core/test_worker_registry.py`, `tests/features/health/test_router.py`,
`tests/test_migration_0011.py`.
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
`tests/workflows/scans/test_parser_differential_rule.py` check it; it raised the soft limit of
`run_scan` to 14 700 s. The current soft limit is 16 200 s and the hard limit 17 700 s,
covering `multi-cwe-v0.31`'s worst case of 16 020 s.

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

`multi-cwe-v0.12` (the standard scan mode from 2026-11-20 to 2026-11-22; then `multi-cwe-v0.18`, `multi-cwe-v0.19` and
`multi-cwe-v0.21`, now `multi-cwe-v0.26`) is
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
at the top of the Python config, `"review_scope": "review-scope-v1"` (`profile.load_profile` accepted a scope of
`REVIEW_SCOPES` for a Python config only until `command-injection-v0.11`, see below). `workflows/scans/scope_step.scope_and_store` runs after `scan_language` has
adjudicated the run and rewrites the run's `assessments.json` when a unit moved; every caller of `scan_language` goes
through it: `task.scan_snapshot` (single profile, before `hold_unranked`), `families.scan_language_families` (primary
member) and `scripts/scan_families.py` (a member scanned alone). It calls
`triage/scoped_review.scope_review_list` (`review-scope-after-adjudication-v1`): adjudication first, scope after. A unit
still under review in test code becomes `out_of_scope` (`S1_OUTSIDE_REVIEW_SCOPE`), keeping its priority, alerts and
reason ledger; a unit an evidence rule filtered keeps its record in any file, so "filtered by evidence" counts the same
units with and without the scope. `triage/review_scope.py` is pinned by the CWE-89 measurement: call it, do not edit it.
`analysis.py` and `adjudicate.py` are untouched; a config without the key gets its result back, object for object.
`multi-cwe-v0.21` (the standard scan mode and the form's default from 2026-11-25 to 2026-11-26) and `multi-cwe-v0.22`
(the deep-review mode from 2026-11-25 to 2026-11-26; the owner's decision after the third test set, `../docs/plans/pipeline-v2.md`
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
`profiles/command-injection-v0.11/` (experimental) is v0.9 for Python (the same config file) with a new
JavaScript/TypeScript config: v0.3's file plus four project Semgrep rules (`rules/semgrep/command-injection-js-v0.1/`,
one rule per file, staged after the four upstream rules so those keep their staged names), sink locator v2
(`experiments/locators/sink-locator-v2-javascript.yaml`) and `"review_scope": "review-scope-v1"`.
`profile.load_profile` accepts a scope on a Python or JavaScript config (`REVIEW_SCOPE_LANGUAGES`); the scope's
file-name patterns are Python's, so a JavaScript config gets its folder pattern only. Its rule claims are
`rule-claims-v4.json`: v3's entries unchanged plus one `audit` entry per project rule, so every CWE-78 assessment of
this profile, Python included, records `rule-claims-v4`; decisions for Python are v0.9's. `triage/sinks_javascript.py`
resolves a name bound to `promisify(exec|execFile)` of a destructured or imported member only for results of the v2
locator (`_V2_RULE`); a result of v0 or v1 is read as before. A project rule's alert inside a located call makes a P3
candidate when it stands alone; outside any located call it is an unmapped unit at U. No filter rule is added: for
JavaScript/TypeScript only G4 filters. `multi-cwe-v0.26` (the standard scan mode and the form's default from
2026-11-26 to 2026-12-02, when `minimal-v0.2` became the form's default; its locked `COMPOSITION.md` still calls it experimental) is `multi-cwe-v0.21` with this member; every
other member keeps its manifest. `profiles/command-injection-v0.12/` is the member of the deep-review mode: the
Python config file of v0.10 and the JavaScript config file, locator and rule claims of v0.11, all by reference, so
it adds no code; `multi-cwe-v0.27` (the deep-review mode since 2026-11-26) is `multi-cwe-v0.22` with it. The owner
switched the modes after the held-out measurement below (`../docs/plans/pipeline-v2.md` section 22.8). The worst
cases are those of the modes they replace. Development data only (`../docs/plans/pipeline-v2.md` section 22,
`../artifacts/cwe78-js-ext/replay/`): the replay ran in a worker image with the working tree mounted over it, not
through the stack. Measured once on the held-out set H3-JS on 2026-11-26 (`../artifacts/cwe78-js-heldout/`, plan section
22.7: eligible by the pre-registered rule; 18 of 21 cases against 13 for v0.9; requirement 1 not met). Its protocol
names both manifests by hash, so a behaviour change is a new member version, never an edit; the set is used and is
not scanned again. `tests/workflows/scans/test_cwe78_javascript_member.py`,
`tests/scanners/test_priority_review_scope.py`, `tests/triage/test_sinks_javascript.py`; the rules' and the locator's
own cases run with `rules/semgrep/command-injection-js-v0.1/tests/check.py` and
`experiments/locators/check_sink_locator_v2.py` in the worker image.
`profiles/command-injection-js-v0.1/` (experimental, JavaScript/TypeScript only; design `../docs/plans/pipeline-js.md`)
is the JavaScript config of v0.11 with two additions, both opt-in keys of a priority config that `profile.load_profile`
checks. `"codeql_query_pack"` (with `codeql_query_pack_id`, `codeql_pack_files`, `codeql_query_rules`) makes the
primary CodeQL step run the profile's own pack `rules/codeql/command-injection-mcp-js-v0.1` instead of the installed
standard pack: byte copies of the two standard queries (same SHA-256) plus `st/cwe-78-js/mcp-command-injection`, whose
source is the input of an MCP tool call. `analysis.scan_language` passes the pack's path and
`analysis._own_pack_definitions` gives each query the rule ID and pack the config names, so `rule-claims-js-v1.json`
(v4's JavaScript entries; the CodeQL ones name the profile's pack; the MCP query is a `flow` claim with source
`mcp_tool_input`) matches them. `"review_list": "evidence-list-v1"` (JavaScript configs only) runs
`triage/evidence_list.split_review_list` in `scope_step.scope_and_store`, after adjudication and after the review
scope: every unit still under review gets `review_list` (`review` at P1 or P2, `reference` at U, P3 or P4) in its
assessment; disposition, priority, alerts and the adjudication record do not change, and a reference unit is never
counted as filtered or out of scope. `profile.REVIEW_LISTS` and `evidence_list.EVIDENCE_LISTS` name the same lists.
`family-composition-v0.3` (`profile.PRIMARY_PER_LANGUAGE`) lets a member entry of a composite manifest name the
`languages` it serves (`profile.language_view`: the same manifest, fewer configs) and gives each language its own
member that runs the scanners (`profile.check_language_primaries`, `families._ordered`, `families._participating`;
`CompositeProfile.configs` and `task.worst_case_seconds` read the per-language members). `profiles/multi-cwe-v0.28/`
(experimental) is `multi-cwe-v0.26` whose CWE-78 family has `command-injection-v0.9` for Python, by its unchanged
manifest, and `command-injection-js-v0.1` for JavaScript/TypeScript; every other member keeps its manifest and the
worst case is v0.26's. Neither profile is registered in `core/config.py`, the API schema, the form or
`Dockerfile.worker` until the member has been measured; the tests name them through a copy of the settings.
Compositions v0.1 and v0.2 behave as before. Tests: `tests/triage/test_evidence_list.py`,
`tests/workflows/scans/test_cwe78_javascript_flow.py`; the pack's own cases run with
`rules/codeql/command-injection-mcp-js-v0.1/tests/check.py` in the worker image. Measured once on the new set H4-JS
on 2026-11-27 (`../artifacts/cwe78-js-flow/heldout/REPORT.md`, `../docs/plans/pipeline-js.md` section 10): the
frozen scorer's verdict is "không đọc được" (the application's unpack refused one archive the round had built);
by the reading written down before scoring, without that case, the verdict is "không đạt": the review list finds
more cases than each tool (18 against 6, 16, 16 of 30) but not fewer safe-labelled units (3 against 3, 3, 0). The
profiles stay unregistered and the scan modes unchanged. The protocol names the manifest by hash, so a behaviour
change is a new member version, never an edit; the set is used and is not scanned again.
`"review_list": "evidence-list-v2"` adds a corroboration condition on complete runs: a P1/P2 unit
is on `review` only if its assessment names at least two distinct `tools` or a `finding_evidence`
claim has `claim_family: "flow"` and `audit_oriented: false`; otherwise it is on `reference` with
its own sentence. Missing `tools` or `finding_evidence` counts as not corroborated. Every v2 entry
records `corroboration` (`tools`, `non_audit_flow_rules`). On an incomplete run (`pipeline.status`
not `completed`), the condition is not applied: placement follows v1, the entry has
`run_complete: false`, and P1/P2 gets the incomplete-run sentence. Complete runs omit that key.
`profiles/command-injection-js-v0.2/` (experimental) is v0.1's JavaScript config with only
`config_id` and `review_list` changed, selecting `evidence-list-v2`; packs, claims table, policy
and locator are v0.1's by reference. `families.FAMILY_OF_PROFILE` names `command-injection-js-v0.2`.
`profiles/multi-cwe-v0.32/` (experimental) is `multi-cwe-v0.28` with its CWE-78 JavaScript/TypeScript
member changed to `command-injection-js-v0.2`; every other member keeps its manifest. After its one
measurement on the held-out set H5-JS (2026-11-29, `../artifacts/cwe78-js-h5/REPORT.md`) the owner had
`multi-cwe-v0.32` registered for a trial: in `core/config.py` and the API schema only, not in the form
(`FormProfile` in the frontend excludes it, as it does `multi-cwe-v0.31`); the member stays unregistered.
`Dockerfile.worker` copies the pack `rules/codeql/command-injection-mcp-js-v0.1`, which the member's
JavaScript config names. Tests: `tests/triage/test_evidence_list_v2.py`,
`tests/workflows/scans/test_cwe78_js_corroboration.py`. Design: `../docs/plans/cwe78-js-corroboration.md`.
`profiles/path-traversal-v0.6/` and `profiles/cross-site-scripting-py-v0.1/` (experimental, Python only; design
`../docs/plans/pipeline-py.md`, stage 1) are schema-2 detection members for CWE-22 and CWE-79. Each runs three member
passes (`codeql-<family>`, `semgrep-<family>`, `bandit-<family>`): the standard CodeQL queries directly under
`Security/CWE-022/` (`py/path-injection`, `py/tarslip`) or `Security/CWE-079/` (`py/reflective-xss`,
`py/jinja2/autoescape-false`), the unchanged upstream Semgrep files of `rules/semgrep/path-traversal-py-v0.1` (5) or
`rules/semgrep/cross-site-scripting-py-v0.1` (23), and Bandit `B202` or `B308`, `B701`, `B702`, `B703`, `B704` through
the JSON report. The rules were chosen by a selection rule hashed before anything ran
(`../artifacts/py-families/SELECTION-RULES.md`); every one maps to the family's CWE and the CWE a tool reports is kept.
`"units": "path-call-site-v1"` or `"html-call-site-v1"` (`profile.DETECTION_UNIT_MERGES`) selects the v2 merge of
`detection.keep_detected_v2` with the calls `workflows/scans/call_sites.py` locates for the family: file-access calls
(`open`, `send_file`, `os.remove`, `shutil.copyfile`, `Path(...).read_text`, `extractall` and the like) or HTML-output
calls (`HttpResponse` and four subclasses, `make_response`, `Response`, `render_template_string`, `mark_safe`,
`SafeString`, `SafeText`, `format_html`, `Markup`, `Template`, `Environment`; names are resolved through the file's
imports). The path locator names the file access, never the path-building call: CodeQL reports the path argument, which
is often an `os.path.join(...)` call, while Semgrep and Bandit report the `open(...)` call, and they must meet in one
unit. The callee lists come from a synthetic probe (`../artifacts/py-families/probe/CALLEES.md`). `detection.SiteWording`
carries the unit's sink kind (`file-access-call`, `html-output-call`), both reasons and the predicate name; its default
is the SQL wording, so the SQL merge modes produce what they did. Units are `detection-units-v2` at tier U with
`K10_DETECTED_KEPT`, the config's `review-scope-v1` applies, and **nothing is filtered**: `path-traversal-v0.6` does not
replace `path-traversal-v0.5`, which filters by its barrier evidence. An evidence rule for either family needs its own
gate first and is never another family's rule. `profiles/multi-cwe-v0.29/` (experimental) is `multi-cwe-v0.26` with
`path-traversal-v0.6` as the Python CWE-22 member and `cross-site-scripting-py-v0.1` added, so its Python run has five
families; every other member keeps its manifest. Each new pass has 500 s, which puts the worst case at 15 540 s, under
the current soft limit of 16 200 s (hard limit 17 700 s, covering v0.31's worst case of
16 020 s); a deep-mode variant would not fit. None of the three profiles is registered in
`core/config.py`, the API schema, the form or `Dockerfile.worker`. A pass name has at most 32 characters
(`tool_runs.tool`): `codeql-evidence-cross-site-scripting` has 36, so an evidence pass for CWE-79 needs another name.
Tests: `tests/workflows/scans/test_call_sites.py`, `tests/workflows/scans/test_python_family_members.py`,
`tests/workflows/scans/test_python_families_composite.py` (the composite through the scan task, the database and the
API; it names the profile through a copy of the settings). Not measured:
the project has no labelled real Python code for CWE-79 and has run no pattern tool on real Python code for CWE-22; the
acceptance run used synthetic files only (`../artifacts/py-families/acceptance/`).
`profiles/path-traversal-v0.7/` (experimental, Python only; stage 2a of `../docs/plans/pipeline-py.md`) is
`path-traversal-v0.6` with the family's own barrier evidence on merged units. Three opt-in keys carry it, and a profile
without them behaves as before. (1) A schema-2 detection config may name `codeql_query_pack`
(`profile._detection_query_pack` now also checks schema 2): the member's CodeQL pass runs
`rules/codeql/path-traversal-py-v0.3`, byte copies of the baseline query `st/cwe-22/none`, the evidence query
`st/cwe-22/all`, `SafetyEvidence.qll` (the files `path-traversal-v0.2` pins, same SHA-256) and the standard `TarSlip.ql`.
The baseline alerts are the member's CodeQL path alerts; the evidence query's results sit in the unit of the baseline
alert at the same place, as in v0.5. (2) `"pass_timeout_seconds": {"semgrep": 240, "bandit": 120}` in a schema-2 config
gives the member's Semgrep and Bandit passes a time limit of their own (`profile.pass_timeout_seconds`,
`passes._pass_timeout`, summed per tool by `task.worst_case_seconds`), so the CodeQL pass keeps the 1200 s v0.5 gives
the two queries; a separate evidence pass of that size does not fit under the soft limit. (3) `"barrier_evidence"` in
the manifest (`profile.DetectionBarriers`: rule `G1_CODEQL_SAFETY_EVIDENCE` as v0.5 records it, Python, the baseline
and evidence rules; accepted only for schema 2, units `path-call-site-v1`, the profile's own pack, and never together
with an `evidence` block). In the merging branch of `detection.scan_language_detection` such a member calls
`triage/path_barrier_units.adjudicate_barrier_units` (pure, `path-barrier-units-v1`) and then
`scoped_review.scope_review_list`: adjudication first, the review scope after. The rule calls the two pinned functions
of v0.5 as they are, `safety_evidence.assess_with_evidence` and `safety_ledger_v2.apply_ledger_v2`, on the results of
the two pack queries, so every baseline location gets exactly v0.5's decision; a merged unit is filtered (P4,
`EV_HIDDEN_BY_EVIDENCE`) only when the member's run is complete, every baseline location in it is filtered and it holds
no other alert. A Semgrep, Bandit or `py/tarslip` alert has no evidence rule, so a unit that holds one is kept
(`EV_KEPT_UNIT_NOT_FULLY_REFUTED`, `another_alert_in_the_unit_has_no_evidence_rule`), as is a unit with a second
location that is kept, and a unit in a file the locator could not parse (`calls_of_the_file_were_not_located`: without
located calls another tool's alert at the same call may sit in another unit). The loader ties the rule to what runs: it
reads the `@id` of every query in `codeql_queries` and requires both barrier rules among them (an evidence query that
never ran would make silence filter everything), requires every `.qll` of the pack to be pinned, and refuses a null
pack. `adjudication.locations` records each location's decision and
`path_barrier_units.lost_against_locations` counts the locations v0.5 would filter that a merged unit keeps. A kept
unit with a location v0.5 keeps at P1 is P1; every other kept unit stays at U. `profiles/multi-cwe-v0.30/`
(experimental, not registered) is `multi-cwe-v0.29` with this member; its worst case is 15 600 s. Acceptance criteria
were hashed before the module was written (`../artifacts/py-families/stage2a/ACCEPTANCE.md`); the replay of the two
queries' stored results (251 earlier scans of members that use the v0.2 pack, 3 114 baseline locations, development
data, no rescan) through the new rule and through v0.5's two functions shows no location filtered that they keep and
no difference of disposition, tier or decision. `passes.py` and `task.py` changed for the time-limit key and
`profile.py`, `detection.py`, `families.py` for the others (all opt-in), so the hash manifests of earlier measurements
that list them record the state at their measurement, not the current files. An independent read-only review by Codex found six of these gaps before any real code was scanned
(`../docs/plans/pipeline-py.md` section 10). Tests: `tests/workflows/scans/test_path_barrier_units.py`,
`tests/workflows/scans/test_path_barrier_member.py`. Measured once on the held-out sets of `../artifacts/py-families/heldout/` (2026-11-27, `../docs/plans/pipeline-py.md` section 13): the barrier step filtered none of the 81 CWE-22 units, so the review list held more safe units than each tool alone; both profiles stay unregistered. `triage/value_proof.py` (`value-origin-v1`, pure) proves that the path argument (CWE-22)
or the HTML argument (CWE-79) of a located call is built from constants, through `const_origin._Prover`, so it accepts
exactly the forms of `const-origin-v1`; it is **not wired into any profile**: its frozen gate on the development set
(`../artifacts/py-families/data/GATES.md`, `GATE-RESULT.md`) ended "too little data" for CWE-22 and "stop" for CWE-79.
Tests: `tests/triage/test_value_proof.py`.
`multi-cwe-v0.14` (experimental) is `multi-cwe-v0.13` plus `"review_order": "evidence-order-v1"` in the composite
manifest (`CompositeProfile.review_order`; `profile.REVIEW_ORDERS` is the only accepted value). Units, tiers, filter
decisions, run status and SARIF are v0.13's; only the default order of `GET /scans/{id}/units` changes
(`service.EVIDENCE_ORDER_PROFILES`, `service.default_order`, `ScanRead.review_order`). `order=queue|evidence|placement`
picks the order for any scan (omitted: `review_order`, unchanged). `queue` is the tier, then the unit key; `evidence`
keeps ties in queue order and `queue_position` is the tier/key position; `placement` (additive, W5) lists the review
list first, then the reference list, then the units outside both, each by queue order, and never changes membership:
the scan page requests it for the default table of a `queue` scan. The evidence order is `app/triage/review_order.order_by_evidence` (pure, stdlib only) over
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

Any language config (priority, detection or safety-evidence) may name `"sarif_reader": "sarif-reader-v2"`
(`scanners/sarif_reader.py`, `app/scanners/README.md`; `profile._check_sarif_reader` refuses another name). No stored
profile names it and nothing is registered: without the key every step is read by `sarif.sarif_findings` alone and every
output is what it was. With it, each step runner (`semgrep.py`, `bandit.py`, `codeql.py`, `eslint.py`, `passes.py`) lets
`sarif_reader.step_complete` decide the step's completeness after `sarif_findings` has read the results, and stores the
reading as `sarif_run` in the step record; `analysis._unanalysed` and `scope_step._py_v2_incomplete_files` take the
files of a partial step from the same reader. `analysis.scan_language`, `scan_language_evidence`,
`detection.scan_language_detection` and the CodeQL member passes of `families.py` pass the key on only when a config
names it (`sarif_reader.reader_kwargs`), so a `run_pipeline_fn` stand-in is called as before. The reader is a reading of
the file, never a rule: what a partial run keeps, G2, G8 and the review lists are untouched, and `compare.py` still shows
the files v1 names. The coverage record (`FileCoverage`: `analysed`, `failed`, `unknown`, default `unknown`) also holds
what Semgrep's `Timeout` messages name: a file with as many rule timeouts as `--timeout-threshold` (default 3,
`SEMGREP_TIMEOUT_THRESHOLD`) was abandoned by Semgrep and is `failed` there, a file with fewer is partially covered
(`rules_failed`, `rule_state`); message text never reaches the step's state or the files a partial step names. Tests:
`tests/scanners/test_sarif_reader.py` (every notification form of the stored logs, on synthetic SARIF),
`tests/scanners/test_sarif_reader_steps.py`, `tests/workflows/scans/test_sarif_reader_composite.py`.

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

Reader v2 (`triage/sinks_javascript_v2.py`, CF-10, `docs/plans/app-completion-cf10.md`) is opt-in
by the language-config key `"javascript_locator": "javascript-sinks-v2"`; only
`command-injection-js-min-v0.2` (the JavaScript CWE-78 member of `minimal-v0.3`) names it, and
without the key `analysis._locate_sinks` reads with v1, byte for byte. In v2 a lexer that follows
strings, template literals, comments and regular expressions decides every argument boundary;
v1's record is reused only where v1 cuts at the same places (cf10 doc section 13: a differential
check against `@babel/parser` found v1 cuts that no parser shares, such as a quote inside a
template's `${}` or a comment-only slot after a trailing comma). Where the lexer is uncertain (two
readings that differ, non-ASCII text in code, a `<` where an operand is expected, a `<` that may
open a JSX tag or a type after `)`, `}`, `await`, `yield` or `>`, an argument-list comma between a
`<` and a `>`) the call stays located with `arguments_unknown`, unless a second lexer reading that
knows which `)` ends a call or a statement head confirms v1's cut exactly. A call whose text holds
an HTML-like comment (`<!--`, or `-->` at a line start) or whose callee is not a locator shape
(`_CALLEE_SHAPE`) keeps `arguments_unknown` (review of 15/12, section 12), and an optional call
`cp.exec?.()` has its `?.` left out when the sink kind is resolved; v1 keeps all these defects on
purpose, for the old profiles. `experiments/tests/test_reader_v2_differential.py` checks a
generated corpus against the parser in CI. No change may make v2 leave out a call it kept: a new
guard only withholds arguments. Because a recovered call can turn a partial run
complete while an alert inside a callback is still attributed to the enclosing call by containment,
`profile.check_javascript_locator`
refuses the key on a config with any `adjudication` key or Bandit, when the profile is loaded and
again before the reader runs. Do not lift that refusal before callback attribution is fixed. Tests:
`tests/triage/test_sinks_javascript_v2.py`, `tests/workflows/scans/test_cf10_javascript_locator.py`.

`sql-injection-v0.10` is a detection member with `DetectionProfile.value_evidence` (`ValueEvidence`),
used by the API-registered experimental `multi-cwe-v0.31`, which replaces v0.27's SQL member only.
`families.evidence_pass_spec` selects either the old evidence pack or the value pack; the new pack
runs four v0.2 queries as `codeql-evidence-sql-injection` (180 s). In Python, detection runs
`triage.sql_value_lists.values_step`, then `scope_review_list`, then `split_bandit_base`.
The value step projects only alerts from the three SQL detection passes, with `callee: None`,
for the measured origins, Pyright and combine ports. Pyright uses `invoke_fn` with environment
keys scrubbed case-insensitively and a shared 300 s budget for its version and analysis calls;
classification, mirroring and instrumentation do not count. A failed Python run skips the value
and list steps and leaves alerts to the existing not-ranked hold, as v0.7 does. A partial run
leaves D empty with `run_incomplete` and still assigns lists. A failed evidence pass, classifier
exception or Pyright failure also leaves D empty. `classifier_failed` also covers evidence-conversion
and combine errors: the pinned `LIST.md` names four failure reasons. Only remaining Python
review units whose paths end in `.py` get `bandit-base-list-v1`, matching the gate-5 population:
D first goes to reference, then Bandit/CodeQL units to
review, Semgrep-only units to reference. Dispositions never change. D proofs and step failure
reasons persist in adjudication; JavaScript gets no list. The v0.9 G10 branch stays separate.
`scripts.check_worker` requires the Pyright version in `tools/pyright/pins.env` when any registered
member has `value_evidence`; a worker image without Pyright no longer starts.
P depends on the worker's Python environment: Pyright resolves imports from `/opt/venv`, so a
backend dependency bump can change P without any pinned hash changing.
The family run's `evidence_steps` includes `sql-values`, with its failure reason after the status
when it did not complete. Tests: `tests/workflows/scans/test_sql_value_member.py`.
The list is also stored in the nullable column `unit_assessments.review_list` (`review` or `reference`;
migration `0010`, CHECK `ck_unit_assessment_review_list`), set by `persist.py` from
`assessment["review_list"]["list"]`. Every count reads it: a review-disposition unit whose column is `reference`
counts under `reference`, not `review`, in family and per-language runs and in `disposition_counts`; the report
adds `reference` to its rows and stages; the comparison has `new_reference`; `/report.sarif` carries `reviewList`.
`GET /scans/{id}/units?review_list=review|reference` filters (a NULL column with disposition `review` counts as
`review`, so older scans keep their list). Scans without lists give the same numbers as before plus `reference: 0`.
`ReviewListRead.reason` is free text, so evidence-list-v1's sentences also validate.
Tests: `tests/workflows/scans/test_review_list_api.py`.

The task's time limits and the broker's visibility timeout cover the largest profile
(`task.worst_case_seconds`); change them together. `SCAN_TIME_LIMIT_SECONDS` may lower the soft
limit for an operator's test of the processing time limit only. `multi-cwe-v0.31` needs 16 020 s (v0.27's
15 540 s plus 180 s evidence and 300 s Pyright): the soft limit is 16 200 s, the hard limit
17 700 s and the visibility timeout 5 h (18 000 s,
`app/workers/celery_app.py`).

The unregistered Python CWE-78 members `command-injection-py-v0.1` and
`command-injection-py-v0.2` select `triage/sinks_python_v2.py` with `python-sinks-v2`,
adding pexpect and anyio calls while leaving the measured v1 locator unchanged. Three B1
Semgrep audit rules (`st-py-asyncio-shell`, `st-py-pexpect`, `st-py-anyio-process`) and the B2
CodeQL pack `rules/codeql/command-injection-wrapper-py-v0.1` add alerts. The pack includes two
byte-identical standard queries and `st/cwe-78-py/wrapper-call-site`. After adjudication and
scope, `evidence-list-py-v1` puts a unit on review with two distinct tools or a non-audit
flow claim, at any tier; incomplete runs keep every review unit on review. In v0.2 only the
B2 claim changes from flow to audit, so B2-only units join reference; B2 stays in LT and the
list filters nothing. Under v0.2 a B2-only unit at a located call would move from P2
(decision D30) to P3 (D40) because the tier reads the claim family; dispositions do not
change (every CodeQL alert is a flow claim for adjudication, `adjudicate.py` around line
768); no such unit exists on the development data; the lists ignore tier.
`multi-cwe-v0.33`/`v0.34` use v0.1/v0.2 only for Python and keep the
other members unchanged. Neither pair is registered. The v0.1 development gate passed;
its stored-data carry-over and known locator/reconciliation limits are recorded in
`../docs/plans/cwe78-py-both.md`. Do not edit the pinned member rules, pack or old profiles.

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

## Trial integration of 2026-12-01: evidence states, cells, shared safety policy

Everything in this section is a TRIAL integration in the worktree `-a3`; the candidate worktree `-int2` adds the product-fix lifecycle (claims, leases, cancel, retry) to it (`artifacts/post-h7-improvement/INTEGRATION/CANDIDATE-INT2-2026-12-02.md`). No default changes and no existing profile is
edited. The interface document is `artifacts/post-h7-improvement/INTEGRATION/OUTPUT-SCHEMA.md` (with its changelog).

- **The candidate `minimal-v0.1` and the safety-policy step (in the scan path, opt-in by profile).** A composite
  profile manifest may carry `"safety_policy": {"version": "shared-safety-v1", "mode": "cautious"}`
  (`scanners/profile.py::SafetyPolicySpec`); `minimal-v0.1` is the one registered profile with the key (accepted by
  `ScanCreate.profile`, never offered by the form; no default names it). For such a scan `workflows/scans/task.py` passes
  `workflows/scans/policy_step.PolicyStep` to `scan_language_families` as its `MemberHook`: after each member's
  adjudication every proposal of a rule to filter a unit is reviewed — safe on evidence stays filtered, a conditional
  state and a state without enough evidence are kept — and a filter is REFUSED when no proof of it names a file and a
  line or when a step the rule reads has no recorded status. The step never filters a unit a member kept and never
  changes a member's `adjudication` record. Every unit the scan stores then gets an evidence dossier
  (`triage/dossier.py`, `evidence-dossier-v1`, eight parts: sources, location, code evidence, conditions, assumptions,
  coverage, priority, decision), units of a failed member and held units included. Stored: `policy_decision` and
  `dossier` inside the assessment; `config["safety_policy"]` per language. No table or column was added. Read-only
  endpoints (`workflows/scans/policy_router.py`): `GET /scans/{scan_id}/policy` and
  `GET /scans/{scan_id}/units/{unit_id}/dossier`, 404 for a scan whose profile names no policy, and 404 that names the scan's state for a scan that holds no stored result (`queued`, `running`, `failed`, `interrupted`, `cancelled`). Both answers carry `scan_status` and `complete`: only `completed` is complete, a `partial` scan is served and marked not complete. The policy summary and the dossiers are written by `persist_scan_result` in the same claim-fenced transaction as the units, so a scan that lost its lease (cancelled, interrupted, claimed again) stores neither (`tests/workflows/scans/test_policy_lifecycle.py`). Filtered counts are
  split and never added up. `scripts/dossier_completeness.py` computes the completeness rate of each dossier part per
  weakness group on any stored `assessments.json`. A scan of any other profile never meets the step. Tests:
  `tests/workflows/scans/test_policy_step.py`, `test_policy_scan_task.py`, `tests/test_dossier_completeness.py`.
- **`minimal-v0.1`** (the owner's candidate of 2026-12-01, not an accepted architecture): command injection on
  `command-injection-py-min-v0.1` (py-v0.3 without rules G1, G3 and the CodeQL evidence step) and
  `command-injection-js-min-v0.1` (js-v0.2 without rule G4 and its Semgrep evidence step), two lists by the members'
  own rule; SQL injection in Python on `sql-injection-v0.10` (the list rooted in the base tool), in
  JavaScript/TypeScript on `sql-injection-v0.4`; path traversal, cross-site scripting and SSRF on the default
  composite's members, one list each.
- **`minimal-v0.3`** (CF-10, registered in `core/config.py`, opt-in, no default names it): `minimal-v0.2` whose
  JavaScript CWE-78 member is `command-injection-js-min-v0.2` (js-min-v0.1 plus sink reader v2, above). No rule
  of that member can filter. A run it makes complete applies `evidence-list-v2`'s corroboration, so a
  single-tool P1/P2 unit that was on the review list only because the run was partial moves to the reference
  list, never to `filtered`.
- **The cell layer is NOT on the scan path.** `scanners/cells.py`, `cell_variants.py`, `candidates.py`,
  `triage/unified_list.py`, `triage/contribution.py`, `workflows/scans/cell_core.py` and `profiles/cells/` stay in the
  tree so that the trial replays of 2026-12-01 remain reproducible; nothing the worker or the API imports loads them
  (`test_the_scan_path_does_not_import_the_cell_layer`). `cell_core` takes its coverage and source-reading helpers
  from `policy_step`.
- **Facts read from source for the policy** (`triage/source_facts.py`, text only): the three channels (rules G8 and G2) of a constant
  command (`cwd`, `stdin`, `input`: not passed / unknown / proven with file and line), the kind of path normalisation
  and whether the root is absolute, upload destinations, SQL values taken from the environment. They are new evidence
  of the new provider versions and are stored with the decision; no stored member record is changed.

- **Evidence states read from the stored record** (agent C's patch a): `triage/exec_forms.py` (`exec-forms-v1`: what a
  constant command hands control to), `triage/filter_assumptions.py` (`filter-assumptions-v1`: typed assumptions, gaps and
  one of three states for a FILTERED unit, derived at read time), `triage/evidence_record.py` (the same state stored with
  the decision when the config has `adjudication.assumption_record`), and the read-only endpoint
  `GET /scans/{scan_id}/units/{unit_id}/assumptions` (`workflows/scans/assumption_router.py`, `_service.py`, `_schemas.py`).
  It is a transparency change: no decision, list or stored byte changes. "Conditional" counts are upper bounds and "not
  enough evidence" counts are lower bounds. A state is not a verdict on the code.
- **An evidence gap means not filtered** (patch b): `triage/constant_scope.py` (`constant-scope-v1`), member
  `profiles/command-injection-py-v0.4/` (py-v0.3 plus the two keys; unregistered).
- **Cells (trial replays only, not in the scan path)** (`scanners/cells.py`, `profiles/cells/`, specification
  `CELLS.md` and `CELLS-ADDENDUM-1.md`): one analysis
  family on one language, pinning one existing member, with a switch for every detection source, evidence step, rule
  family, the merge, the review scope, the list policy and the threat-model mode. An A2-equivalent cell writes the
  member's four files byte for byte. `workflows/scans/cell_core.py` is the entry point (`run_cell`, `replay_cell`);
  `scanners/cell_variants.py` holds the configuration variants prepared for comparison; `scanners/candidates.py` the
  registry of candidate members; `scripts/make_cell.py` writes a manifest.
- **Shared safety policy** (`triage/safety_policy.py`, `shared-safety-v1`), applied only by a cell that names it. It
  reviews the units the member's rules FILTERED and never filters a unit they kept. Safe on evidence stays filtered;
  conditionally safe is kept in the cautious mode and filtered in the trusted-environment mode only when every blocking
  assumption is declared with a basis and its condition is established; not enough evidence is kept in both modes. It
  fails closed on a proof that stores no command, on `cwd` / `stdin` / `input` that are not established, on a program or
  subcommand in no table, on a form of execution the command does not fix, on an incomplete step and on unknown file
  coverage. Removing evidence never moves a unit from kept to filtered (`tests/triage/test_policy_monotonicity.py`).
- **Evidence providers** (`triage/evidence_providers.py`): one interface, one provider per family and language; the
  closed program table `exec-forms-closed-v1` is opt-in inside `exec_forms.py` and is a safety correction, never a way of
  reducing false alerts. `scanners/sarif_reader.py` (reader v2, agent K's) is integrated with its opt-in config key
  `"sarif_reader": "sarif-reader-v2"`: no existing profile has the key, so the old reader stays the default. The cell
  core always reads the file coverage of a partial step through it (three states; neither `failed` nor `unknown` is
  ever analysed) and takes Semgrep's file-abandon threshold from the step's own stored command line
  (`cell_core.semgrep_threshold`, recorded in `cell-run.json`).
- **Lists** (`triage/unified_list.py`): `unified-list-v0` (L0), `unified-rank-v2` (L1), beside the member's own lists
  (L2). A list is a reading order and is never counted as a reduction of false alerts.
- **Counterexample suite** (`tests/counterexamples/`, agent J's, copied unchanged): a DEVELOPMENT suite, never
  independent evidence. `COUNTEREXAMPLE_ADAPTER=tests.counterexample_policy_adapter:policy` points it at the policy.
