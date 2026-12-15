# Frontend — agent guide

React 19 + TypeScript (strict) + Vite, organized after
[bulletproof-react](https://github.com/alan2207/bulletproof-react). This file is
the source of truth for how code in `frontend/` is structured and written.
Product context and backend scope live in `../README.md` and `../docs/architecture.md`.

## Commands

Run from `frontend/`. Node 24.

| Command                                    | Purpose                                                                                          |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------ |
| `npm run dev`                              | Vite dev server on :5173; proxies `/api` to `API_PROXY_TARGET` (default `http://localhost:8000`) |
| `npm run check`                            | typecheck + lint + format check + tests. **Run before finishing any change.**                    |
| `npm test` / `npm run test:watch`          | Vitest (jsdom)                                                                                   |
| `npm run test:e2e` / `npm run test:e2e:ui` | Playwright browser tests / interactive UI                                                        |
| `npm run test:e2e:install`                 | Install the Chromium browser used by E2E tests                                                   |
| `npm run format`                           | Prettier, including Tailwind class sorting                                                       |
| `npm run build`                            | Type-check and production build                                                                  |
| `npm run gen:api`                          | Regenerate `src/types/api-schema.d.ts` from `openapi.json`                                       |

Whole stack: `docker compose -f compose.yaml -f compose.dev.yaml up --build -d`
from the repo root (FE with HMR on :5173).

## Project structure

```
src/
├── app/                 # Application layer
│   ├── index.tsx        # <App/>: creates QueryClient + router
│   ├── provider.tsx     # ErrorBoundary, theme, React Query, tooltips, toaster
│   ├── router.tsx       # Route tree, search validation, loaders
│   └── routes/          # One file per route; composes features
├── components/          # Shared, feature-agnostic UI
│   ├── ui/              # shadcn/ui (generated; see "UI components")
│   ├── layouts/         # App shell: sidebar, header, breadcrumbs, theme toggle
│   ├── errors/          # Error boundary and route error fallbacks
│   └── common/          # Design-system blocks: page header, stat tile, section card, tone badge, …
├── config/              # env.ts (validated VITE_APP_* vars), paths.ts (route paths/labels)
├── features/            # Feature modules — see below
├── hooks/               # Shared hooks
├── lib/                 # Preconfigured libraries: api-client.ts, react-query.ts, utils.ts (cn)
├── testing/             # Shared MSW fixtures/handlers for opt-in dev mock mode
├── types/               # api-schema.d.ts (generated), api.ts, router.ts (route typing)
└── utils/               # Shared pure helpers (format.ts)

tests/
├── integration/         # App workflows and HTTP/query integration tests
├── unit/                # Necessary isolated algorithm/policy regressions only
├── e2e/                 # Playwright browser workflows (*.spec.ts)
├── support/             # renderApp, MSW server and browser API fixtures
├── setup-tests.ts       # Vitest setup
└── architecture.test.ts # Production import and test separation checks
```

### Features

Each feature is self-contained. Create only the folders you need:

```
src/features/<feature>/
├── api/         # One file per endpoint: fetcher + queryOptions + hook
├── components/  # Feature components
├── hooks/       # Feature hooks that are not API hooks
├── stores/      # Feature client state (only if really needed)
├── types/       # Feature types and constants (index.ts)
└── utils/       # Feature helpers
```

Current features: `projects` (list, detail, create), `health` (readiness/liveness),
and `scans` (create, status polling, analysis families, units and evidence, report, and since
2026-12-14 the lists across scans, the overview, uploads, the review sheet and the policy dossier:
see "Lists, uploads, review sheet and dossier" below), and since 2026-12-15 `data-management`
(archive, trash, restore, permanent deletion, protection: see "Data management" below).

A scan's state is shown by `SCAN_STATUSES` (Vietnamese labels for the seven API states); the five
terminal states are never merged. `scan-lifecycle.tsx` shows a queued or running scan with its
worker and lease and a "Hủy lượt quét" button (`cancel-scan.ts`), and a scan without any result
(`NO_RESULT_STATUSES`: failed, interrupted, cancelled) with its reason, the sentence that this is not
"no findings", and "Quét lại" (`retry-scan.ts`, which navigates to the new scan) or a link to the
scan that already repeats it; such a page shows no list, counts or comparison. A partial scan names
each tool run that did not complete and the files it did not analyse (`unanalysed_files`), and any
scan names the evidence steps of its family runs that did not complete (`incompleteEvidenceSteps`):
a tool such as Joern is never presented as evidence unless its step completed for that scan. The
system page has a fifth card, "Worker quét", and lists the tools each live worker reported
(`ANALYSIS_TOOLS`, a missing tool as "không có"); the form warns when the chosen profile needs Joern
and no live worker has it (`profilesWithoutJoern`, passed in by the project route). A 503 on scan
creation says the queue (Redis) is down and the scan was recorded as failed
(`tests/integration/scans/lifecycle.test.tsx`, `tests/e2e/scan-lifecycle.spec.ts`).

A scan has one or more analysis families (one CWE each, `ScanFamilies`). The family filter
is URL state (`?family=`) like tier, tool and list. A unit shows two separate facts: the
filter decision (`disposition`) and what the evidence says (`evidence_state`); never merge
them into one label, and never present a unit without refuting evidence as safe.
A family that is only detected and kept (`sql-injection`, CWE-89, profiles `multi-cwe-v0.2`,
`multi-cwe-v0.3` and the experimental `multi-cwe-v0.4`) shows its units at tier U with the
evidence state "Chưa đủ bằng chứng" and is never in the filtered list. Under `multi-cwe-v0.3` one
unit may hold alerts of several tools (Semgrep, Bandit, CodeQL) when they lie inside one SQL
execution call; under `multi-cwe-v0.4` a Bandit alert on the statement that builds the query may
also join the unit of the call that runs it. The experimental `multi-cwe-v0.5` adds the family
`cross-site-scripting` (CWE-79, JavaScript/TypeScript, CodeQL only), detected and kept the same
way, and the experimental `multi-cwe-v0.6` adds the family `ssrf` (CWE-918, server-side request
forgery, Python and JavaScript/TypeScript, CodeQL only) on top of those four; the experimental
`multi-cwe-v0.7` adds the family `path-traversal-js` (CWE-22 for JavaScript/TypeScript, CodeQL only)
on top of those five. The experimental `multi-cwe-v0.8`, the form's fourth entry, has the
five families of `multi-cwe-v0.6` and gives CWE-22 (`path-traversal`) a member per language: the family
table shows each language's member, state and counts when the family has no single `profile_id`, and
the report's family table adds a "Theo ngôn ngữ" column. `multi-cwe-v0.7` stays in the list, labeled
as the measured experiment, and its scans still show `path-traversal-js` as a family of its own.
The unit sheet lists each alert with its own pass, language and location: under `multi-cwe-v0.8` both
languages run a pass named `codeql-path-traversal`, so the language names the tool run and raw SARIF.
The two scan modes are the form's first two entries since 2026-11-26: `multi-cwe-v0.26` ("Quét thường"; the default until 2026-12-02, when `minimal-v0.2` became the form's default and the first entry: `DEFAULT_PROFILE` in `create-scan.ts`; every other profile is shown with `KNOWN_LIMITATIONS_NOTE`, a neutral statement that it has known limitations and that no mode is claimed safe); since 2026-12-15 `minimal-v0.3` (minimal-v0.2 with the JavaScript sink reader v2, docs/plans/app-completion-cf10.md and app-completion-v03.md) is the default and the first entry, labelled "Cấu hình tối giản (mặc định)", and `minimal-v0.2` follows it as "Cấu hình tối giản v0.2 · bản tái lập thực nghiệm của đề án" with its own note in `PROFILE_NOTES` (the CF-10 limitation; it filters nothing, so `KNOWN_LIMITATIONS_NOTE` would be wrong for it)
and `multi-cwe-v0.27` ("Rà sâu"). They are the modes of 2026-11-25 described next, with a CWE-78 member that adds
project Semgrep rules, sink locator v2 and a review scope for JavaScript/TypeScript (`command-injection-v0.11` and
`command-injection-v0.12`); their descriptions start with what changed for JavaScript/TypeScript and the one
measurement on the held-out set, then repeat the text of the mode they replace. `multi-cwe-v0.21` and
`multi-cwe-v0.22` are listed as "bản trước 26/11" before the modes of "bản trước 25/11". The modes of 2026-11-25
were: `multi-cwe-v0.21` ("Quét thường", the default from 2026-11-25 to 2026-11-26:
`multi-cwe-v0.19` with the CWE-78 member `command-injection-v0.9`, reason ledger, rule G8 and a review scope for
Python test code) and `multi-cwe-v0.22` ("Rà sâu": `multi-cwe-v0.20` with `command-injection-v0.10`, rule G9 confirmed
by Joern; its description says a worker without Joern still finishes and filters nothing by G9). Both descriptions say
a unit out of scope is stored and counted apart, not filtered, and give the one measurement on the third test set.
Exactly one label starts with "Quét thường · " and one with "Rà sâu · " (tests pick the modes by that prefix).
`multi-cwe-v0.9` ("Rà sâu, bản đã đo", Bandit writing SARIF itself) follows them; the modes they replace are listed
newest first after the experimental entries: `multi-cwe-v0.19` and `multi-cwe-v0.20` ("bản trước 25/11", the same
members without the review scope), then `multi-cwe-v0.18` and `multi-cwe-v0.13` ("bản trước 24/11") before
`multi-cwe-v0.12` ("bản trước 23/11"). The experimental `multi-cwe-v0.23` and `multi-cwe-v0.24` ("thử nghiệm: phạm vi
rà CWE-78 và CWE-89": the modes whose CWE-89 member also leaves Python test code out of the review list) follow
`multi-cwe-v0.17`, and the experimental `multi-cwe-v0.25` ("Rà sâu, thử nghiệm: gạn CWE-89 theo bằng chứng (G10)")
follows them: `multi-cwe-v0.24` whose CWE-89 member filters a Bandit-only unit by rule G10
(`FILTER_RULES.G10_SQL_TEXT_NOT_DATA`; the five `KEPT_REASONS` that start with `sql_text_` or
`rule_without_sql_text_evidence` say why a unit stayed). Its filtered CWE-89 units appear in "Đã gạn" with that rule,
the original Bandit alert stays in the unit sheet and the SARIF export. Under `multi-cwe-v0.26` and
`multi-cwe-v0.27` a JavaScript/TypeScript CWE-78 unit in a `test`, `tests` or
`testing` folder is in "Ngoài phạm vi rà" and a unit that holds only an alert of a project rule
(`st-js-…`) is at tier P3, or at tier U when the alert lies in no located call; the single profiles
`command-injection-v0.11` and `command-injection-v0.12` follow `command-injection-v0.10`. The single profiles
`command-injection-v0.9` and `command-injection-v0.10` follow `command-injection-v0.8`. The report's family table
lists, per language, what ran ("đã chạy: …", a partial or failed step marked), from `languages[].steps`.
Among the single-family entries, `command-injection-v0.5` follows `command-injection-v0.4`: CWE-78 as v0.3, with Bandit
read from its JSON report, the profile of the CWE-78 Python measurement; the experimental `command-injection-v0.6`
(per-candidate adjudication of a partial Python run) follows it, then the experimental `command-injection-v0.7`
(adjudication reason by reason, rule G8) and the experimental `command-injection-v0.8` (v0.7 plus rule G9: a command the
system proves is built from constants and Joern confirms; `FILTER_RULES.G9_CONSTANT_ORIGIN`,
`KEPT_REASONS.constant_origin_not_confirmed_by_second_source`). A worker built without Joern keeps every such unit with
"Bước chạy bằng chứng không hoàn tất". For a decision with a ledger (`adjudication.reasons`), the unit sheet shows the
table "Lý do báo và trạng thái": one row per alert with its tool, rule and `raw_id`, claim (`CLAIM_FAMILIES`), status
(`REASON_STATUSES`) and the rule that refuted it or why it keeps the unit (`tests/integration/scans/adjudication.test.tsx`).
Under the experimental `path-traversal-v0.4` (CWE-22 Python, after `path-traversal-v0.2` in the form) each row also lists
its flows, one per source, each with its own status (column "Luồng (nguồn)"). Every raw alert in the unit sheet with a
`sarif_run_index`/`sarif_result_index` has the button "Mở kết quả trong report.sarif", which opens `sarif-result-sheet.tsx`
on that result. Both sheets widen with `data-[side=right]:sm:max-w-2xl`: the vendored sheet's own
`data-[side=right]:sm:max-w-sm` outranks a plain `sm:max-w-2xl`. `tests/e2e/path-traversal-ledger-full-stack.spec.ts` follows
a kept, a filtered and a two-flow unit from the sheet to the downloaded SARIF on the complete stack (`FULL_STACK_URL`,
`FULL_STACK_LEDGER_EXPECTED`).
`path-traversal-v0.5` (experimental) follows v0.4 in the form; `multi-cwe-v0.12` ("Quét thường, bản trước 23/11", the
standard mode without CWE-22 reason ledgers) follows the replaced modes of 25/11 and 24/11. For a G6 ledger entry (`reason.g6`)
the ledger table adds the column "Bằng chứng G6": each condition in the order G6 checks it (`G6_CONDITIONS`, ✓/✗/—),
the call and how many other alerts in it are not refuted, the compared results' raw IDs and the proof's assumptions
(`ASSUMPTION_STATUSES`). `tests/e2e/multi-cwe-v018-full-stack.spec.ts` creates a v0.18 scan from the form for a
JavaScript and a Python development repository and follows a filtered and a kept unit to the downloaded SARIF.
The experimental `multi-cwe-v0.14` follows `multi-cwe-v0.9` in the form: the deep-review mode whose unit list is in
evidence order by default (`scan.review_order === "evidence"`). Only for such a scan the page shows the switch
"Thứ tự danh sách" (URL state `?order=`, `REVIEW_ORDERS`) and the units table adds the column "Lý do ưu tiên" with each
unit's `review_order` place and reason; a unit without that record shows "—"
(`tests/integration/scans/review-order.test.tsx`).
The experimental `multi-cwe-v0.15`, `multi-cwe-v0.16` and `multi-cwe-v0.17` follow `multi-cwe-v0.14` in the form: the two
CWE-89 modes with the member's declared file scope, then the deep mode with the same-point merge. A unit in CWE-89 Python
test code has the disposition `out_of_scope`, a third list "Ngoài phạm vi rà" (`DISPOSITIONS`) beside the review list and
"Đã gạn": never merge it with the filtered list, since no evidence removed it. The family table has its own column, the
unit sheet says so, the report adds the stage row and the table "Tệp ngoài phạm vi rà" (`out_of_scope_files`, only when
there is one), and the comparison counts a new out-of-scope unit apart (`new_out_of_scope`)
(`tests/integration/scans/review-scope.test.tsx`).
A unit still under review can sit on the review list or the reference list (`review_list`, e.g. `multi-cwe-v0.31`):
the scan page's "Danh sách rà chính" keeps `list=review` in the URL and sends `review_list=review`
to the API, showing the review count without reference units; "Tham khảo: N" (only when N > 0 or
the filter is set) keeps `reviewList=reference` in the URL and sends `review_list=reference` to the API.
The unit sheet shows
the list and its Vietnamese reason (`REVIEW_LISTS`, `REVIEW_LIST_REASONS` in `features/scans/types`), the family
table has a "Tham khảo" column, the report a reference stage row, the comparison notes `new_reference`. The form
is typed against `FormProfile` (the API profiles minus the API-only `multi-cwe-v0.31` and `multi-cwe-v0.32`;
the latter puts a CWE-78 JavaScript/TypeScript unit on the reference list when only one tool's audit rule
reports it; minus also `minimal-v0.1`, the minimal candidate of the trial integration, whose endpoints
`/scans/{id}/policy` and `/scans/{id}/units/{unit_id}/dossier` have no page yet)
(`tests/integration/scans/reference-list.test.tsx`).
The comparison of two scans of one snapshot has its own page, `/scans/$scanId/compare/$baselineId`
(`app/routes/scans/compare.tsx`, `features/scans/components/scan-comparison.tsx`), opened from the scan page's form
"Mã lượt quét mốc" (`compare-form.tsx`). It shows the family table and the changed units by group
(`COMPARISON_GROUPS`); each alert's "run r, result i" opens `sarif-result-sheet.tsx`, which reads that result from the
scan's `report.sarif` (a removed unit's from the baseline's). `tests/integration/scans/compare.test.tsx` uses mocked
HTTP; `tests/e2e/scan-compare-full-stack.spec.ts` runs against the complete stack on stored scans
(`FULL_STACK_URL`, `FULL_STACK_COMPARE_EXPECTED`).
The experimental `multi-cwe-v0.9`, the form's third entry, comes before `multi-cwe-v0.8`: the
same families, with the
JavaScript CWE-22 member filtering by rule G6, so its filtered units appear in the filtered list with
that rule while the original alerts stay in the unit sheet and the SARIF export.
The experimental `multi-cwe-v0.10` (the CWE-1471 pilot) follows `multi-cwe-v0.8` in the form list. It adds the
family `parser-differential`; its kept units show the cross-check of rule G7 under "Bằng chứng đối chiếu" in the
unit sheet, and its filtered units carry `G7_JS_CONTENT_TYPE_AGREEMENT`.
The experimental `multi-cwe-v0.11` (the measured MCP SSRF experiment, not integrated) follows `multi-cwe-v0.10` in the form list:
the families of `multi-cwe-v0.9`, with the `ssrf` family also running the project's MCP tool-input query; its
units look like any other detected-and-kept CWE-918 unit.
`tests/e2e/multi-cwe-full-stack.spec.ts` (`multi-cwe-v0.1`),
`tests/e2e/multi-cwe-v02-full-stack.spec.ts` (`multi-cwe-v0.2`),
`tests/e2e/multi-cwe-v03-full-stack.spec.ts` (`multi-cwe-v0.3`),
`tests/e2e/multi-cwe-v05-full-stack.spec.ts` (`multi-cwe-v0.5`),
`tests/e2e/multi-cwe-v06-full-stack.spec.ts` (`multi-cwe-v0.6`),
`tests/e2e/multi-cwe-v07-full-stack.spec.ts` (`multi-cwe-v0.7`) and
`tests/e2e/multi-cwe-v08-full-stack.spec.ts` (`multi-cwe-v0.8`) are the browser tests
against the complete stack; they are skipped unless `FULL_STACK_URL` is set.

### Lists, uploads, review sheet and dossier (2026-12-14)

Everything stays in `features/scans` (no cross-feature imports); routes compose it.

- **Lists and overview.** `get-scans.ts` (one hook for `/scans` and `/projects/{id}/scans`, polling only
  while a listed scan is queued or running), `get-scan-profiles.ts`, `get-overview.ts` (polling only while
  `scans.queued + scans.running > 0`); `scans-table.tsx`, `scans-list.tsx`, `project-scans.tsx`,
  `recent-scans.tsx`. The `/scans` route keeps its filters in URL state (`app/routes/scans/list-search.ts`:
  `q` at most 100 characters, `profile` 80, as the API); its search box follows a `q` changed from outside
  (Back, a link) without being keyed, since it writes the URL while typing. A scan without a result has
  `counts: null` and shows "—", never 0, and the dashboard shows "—" for units and verdicts while
  `result_scans === 0`; an `/overview` error is shown with its cause and a retry. The table's
  explanations of "—" and of each count are also screen-reader text in the cell (not only a hover
  tooltip), and its verdict column is `VERDICT_COLUMN`. Cross-scan totals come from the API's `latest`
  scope (the newest scan with a result of each snapshot and profile) and the page says so
  (`OVERVIEW_SCOPE_NOTE`). The dashboard's numbers are the `/overview` numbers of the configuration the
  page shows. Creating, retrying or
  cancelling a scan invalidates the lists, `["overview"]` and the snapshot lists (creating also the
  profiles and `["units","list"]`); recording a verdict invalidates the lists and the overview. Tests:
  `tests/integration/scans/scan-list.test.tsx`, `tests/integration/projects/project-scans.test.tsx`,
  `tests/integration/dashboard/overview.test.tsx`.
- **Configurations (profiles) in statistics.** The overview, `/findings` and the project's "Cảnh báo" tab
  count one configuration at a time with `ProfileFilter` (`profile-filter.tsx`), kept in the URL
  (`app/routes/profile-search.ts`: `profile` absent = `DEFAULT_PROFILE`, `all` = all configurations,
  `research` = the research view); `/scans` reuses it with absent (or `all`) = every configuration
  ("Mọi cấu hình", a list of runs, single-profile API filter).
  - `statisticsFilter` (`utils/profiles.ts`) is the ONE place that turns `(profile, research, scope)` into
    what `/overview` and `/units` are asked for; the summary, the table and the dashboard all call it.
    `all` without `research` is "Tất cả cấu hình chuẩn": the API gets the standard profiles as repeated
    `profile` (`api-client` repeats list parameters), so the cards, totals and the unit list never include
    a hidden configuration; with `research` it is "Mọi cấu hình (kể cả nghiên cứu, thử nghiệm)": no
    `profile`, every configuration and scans that recorded none (`allProfilesLabel`).
  - The scope (`scope=all`, cumulative over repeated scans, not statistics) exists only in the research
    view: `AggregateUnitsFilterBar` shows it with `showScope`, else the `latest` note; `findingsSearchSchema`
    turns `scope=all` without `research` into `latest`, and the project tab ignores its local `all` then.
  - `utils/profiles.ts` holds `STANDARD_PROFILES` (minimal-v0.3, minimal-v0.2): the ONE list the scan form
    and every filter offer; anything else is listed only after `ResearchProfilesToggle` ("Hiện cấu hình
    nghiên cứu và thử nghiệm") and stays named wherever a scan of it is shown (`profileName`). Never delete
    or rename a profile. Test: `tests/integration/scans/standard-profiles.test.tsx`.
  - "All configurations" shows `ProfileBreakdown` (one row per shown `by_profile` entry, `ALL_PROFILES_NOTE`)
    and never one total of units; the dashboard drops its unit and verdict cards then, and its project,
    snapshot and scan cards count the requested set. Without `research` only the standard rows are listed;
    the others are counted in one line (`visibleProfiles`, `hiddenProfilesNote`): research configurations
    by number, and scans without a configuration (`by_profile` entry `null`) named apart, never counted as
    a research configuration. The `null` entry is a row of its own only in the research view
    (`profileGroupName`: "Lượt quét không ghi cấu hình"), without links, since no filter names it; a single
    scan without a profile reads "Không ghi cấu hình" (`profileName`). The unit list holds the units of
    the same set as the totals, each row naming its own configuration. The scan card's footer links each
    standard configuration's scans (the scan list filters one configuration), or every scan in the
    research view.
  - A number links to `/findings` with the same `profile`, `list`, `project`, `research` and, when it is
    `all`, `scope` (`ProfileBreakdown` takes the scope it was counted in; the project tab passes its local
    one); the linked total equals the number. Cards name what they count: projects, snapshots, scans, alert units; the reviewer's card is
    "Đã có kết luận người rà" ("thẩm định" names the analysis step).
  - A configuration the API does not know (404 with detail `UNKNOWN_PROFILE_DETAIL`, told apart from a
    missing project by `isUnknownProfileError`) is said once per page by `UnknownProfileNotice` ("Không có
    cấu hình phân tích tên …", button back to `DEFAULT_PROFILE`), in place of the cards, totals and list;
    no retry is offered (4xx are never retried). The dashboard, `/findings` and the project tab read it
    from the summary's own `/overview` request (same key, one fetch).
  - Polling follows `by_profile` (any configuration queued or running), not the filtered `scans`.
  - Tests: `overview.test.tsx`, `findings-page.test.tsx`, `project-findings.test.tsx`.
- **Sources and uploads.** `get-snapshots.ts`, `upload-snapshot.ts`; `snapshots-table.tsx`,
  `project-sources.tsx`, `upload-source-dialog.tsx` (ZIP file or folder). A folder is packed in the browser
  by `utils/pack-folder.ts`, leaving out `DEFAULT_EXCLUSIONS` matched as whole directory segments; limits
  (`UPLOAD_LIMITS`) are checked before reading any file and again by the server, whose 422 reason is shown
  verbatim. Packing is sequential and bounded: one file is read at a time and fed in 4 MB slices through
  fflate's streaming `Zip` (`ZipDeflate` level 6, or `ZipPassThrough` for already-compressed extensions,
  `isPrecompressed`), pausing for the browser after about 16 ms of compression (each file read is a turn
  of its own), and it stops with a `PackError` as soon as the output passes 50 MB, without reading the
  remaining files; a file that can no longer be read is named in the error. Never go back to fflate's one-shot `zip`, which reads every file into memory and
  starts a worker per large file. `lib/api-client.ts` has `apiUpload` (multipart over XMLHttpRequest,
  progress, 180 s timeout, an `AbortSignal`, `onabort`, the same `ApiError`). The dialog passes one
  `AbortController` to packing and upload: "Hủy" while busy stops the work and keeps the selection, Escape
  or the close button stops it and closes the dialog, a click beside the dialog is ignored while busy;
  the packing and upload progress is a `role="status"` region that says "Máy chủ đang kiểm tra và chuyển đổi
  tệp…" once every byte is sent. `CreateScanDialog` takes `snapshot` to scan a snapshot the project holds
  (source `{kind: "snapshot", snapshot_id}`), `returnFocusTo` when it has no trigger (focus goes back to the
  row's "Quét bản này: <tên>" button or to "Tải mã nguồn lên"), and offers "Bản mã nguồn đã có" (the 100
  newest snapshots, and it says so when there are more). Nginx allows 55 MB bodies and 180 s for the upload
  path. Tests: `tests/integration/projects/project-sources.test.tsx`, `upload-source.test.tsx`,
  `tests/unit/pack-folder.test.ts` (round trip, stored vs deflated, early stop, abort).
- **Review sheet.** `create-unit-review.ts`, `get-unit-reviews.ts`, `get-review-sheet.ts`; labels in
  `types/reviews.ts` (`VERDICTS`, `VERDICT_DISCLAIMER`). A verdict is a person's conclusion and appears only
  in its own blocks:
  - the unit sheet's section "Phiếu thẩm định" (`unit-review.tsx`, after the analysis summary): current
    verdict, history and form, the reviewer name remembered in localStorage;
  - the column "Kết luận người rà" (in `units-table.tsx`, merged from the sheet by unit id, one request per
    page). "Thẩm định" stays the analysis decision and never names the reviewer's verdict: a unit without
    one is `VERDICT_UNREVIEWED` ("Chưa có kết luận"), and `VerdictBadge` has `role="img"` so its name
    "Kết luận người rà: …" is what assistive technology reads;
  - the scan page's `review-sheet-card.tsx`: progress on the main review list, CSV (UTF-8 BOM,
    formula-safe cells) and JSON export.
  - It is never mixed with disposition, list, tier or evidence state.
  - The open unit is URL state (`?unit=` in `app/routes/scans/search.ts`), so `/scans/$scanId?unit=<id>`
    opens its sheet.
  - Tests: `tests/integration/scans/review-sheet.test.tsx`, `unit-deep-link.test.tsx`.
- **System-wide alerts.** `get-aggregate-units.ts`; `aggregate-units-{filters,summary,table}.tsx`,
  `project-units.tsx`. The `/findings` route (URL state, `app/routes/findings-search.ts`) and the project's
  "Cảnh báo" tab (local state, its configuration in the page URL; its page returns to 1 whenever what it
  lists changes, Back and Forward included) list `GET /units`; totals come from
  `/overview` (configuration, scope and project only) with `OVERVIEW_SCOPE_NOTE`; a row opens
  `/scans/$scanId?unit=`. Tests:
  `tests/integration/findings/findings-page.test.tsx`, `tests/integration/projects/project-findings.test.tsx`.
- **Browser stubs** (`tests/support/browser-api.ts`, `tests/e2e/policy-dossier.spec.ts`) answer `/policy` and
  the review routes; a page that requests an unstubbed route fails `assertHandled()`.
- **MSW mocks.** `testing/mocks/scan-results.ts` holds what the list, overview and review handlers share
  (`HAS_RESULT`, `bucketOf`, `countedScans` with the backend's `created_at DESC, id DESC` tie-break,
  `verdictCounts`); a scan's verdict counts are those seeded in `listsDb.verdicts`, else the verdicts
  recorded in the review mock, so a test can record a verdict and see the lists and overview change.
- **Policy and dossier** (scans whose profile names a safety policy, `minimal-v0.x`).
  - `get-scan-policy.ts`, `get-unit-dossier.ts`; `scan-policy-card.tsx` on the scan page,
    `policy-dossier.tsx` and `dossier-parts.tsx` in the unit sheet.
  - Only a 404 from `/policy` means "no policy": nothing is rendered. Any other error is shown with its
    cause and a retry, in the scan's card (`role="region"`) and in the unit sheet.
  - An assumption whose `declared` field is absent shows "—" (`declaredLabel`), not "chưa khai báo".
  - The state labels use "lọc" and carry the disclaimer that a state describes evidence, not the code.
    Badges are neutral.
  - `filtered_counts.on_evidence` is never summed with the conditional counts.
  - Tests: `tests/integration/scans/policy-dossier.test.tsx`, `tests/e2e/policy-dossier.spec.ts`
    (mocked).
- **Full stack:** `tests/e2e/app-completion-full-stack.spec.ts` (skipped unless `FULL_STACK_URL`).
  - It uploads `docs/demo/mau-tai-len`, scans it, records a verdict, exports the sheet and opens the unit
    from `/findings`.
  - It checks the dashboard numbers and the rendered counts of the first listed scan with a result
    against the API.
  - It checks both views of "all configurations" against `by_profile`: in normal use the standard rows,
    the hidden line (research configurations counted, unrecorded scans named apart) and cards equal to
    the overview of the standard set; in the research view one row per entry. A number of that table,
    opened with the cumulative scope, gives the same total on `/findings`.

The API serves "lọc" where stored reasons say "gạn" (backend `workflows/scans/terms.py`); never
reintroduce "gạn" in UI text.

### Data management (2026-12-15)

`features/data-management` archives, trashes, restores and permanently deletes projects, snapshots
and scans through `/data/*` (backend `app/workflows/data_lifecycle`). It never deletes or hides a
single alert or unit: a verdict on an alert stays in the review sheet.

- **API.** `preview-impact.ts` (`POST /data/impact` as a query, key `["data","impact",action,refs]`,
  never cached, waits 120 s), `run-action.ts` (`POST /data/actions`, waits `DATA_ACTION_TIMEOUT_MS`
  = 300 s like Nginx's `/api/v1/data/` location, instead of the client's 15 s: a large deletion
  commits before it answers; invalidates `["projects"]`, `["scans"]`,
  `["snapshots"]`, `["overview"]`, `["units"]` and `["data"]`, so lists, the overview, alerts and the
  trash agree), `get-trash.ts` (`["data","trash",{page}]`), `set-protection.ts`
  (`PUT /projects/{id}/protection`; `api.put` in `lib/api-client.ts`). `apiRequest` takes
  `timeoutMs` for such calls.
- **Components.** `ImpactDialog` (the preview's counts, each refused record with the API's reason
  verbatim, for `purge` an input that must equal `confirmation_text` exactly (a selection's text
  carries a digest of its allowed set; on 409 the dialog clears the input and asks for the preview
  again); then the result of each
  record and, when `pending_storage_deletions > 0`, that stored files are still being removed in the
  background; `scheduled_storage_deletions`, the second sweeps of scan folders; for `purge` the
  count of files no record names, `unrecorded_files`, or "có thể có" when it is null),
  `CancelScansButton` (on an `active_scans` blocker of unprotected data only; it lists the scans
  and asks for confirmation before cancelling them),
  `LifecycleActions` (the actions a record's `LifecycleRead` allows; trash and purge disabled with
  the reason for protected data), `StateBadge`, `ProtectionBadge`, `LifecycleBanner` (page of a
  record put away), `ManageDataCard` (actions and `ProtectionControl`), `BulkActionsBar`,
  `StateFilter`, `IncludeArchivedToggle`, `TrashList`. `ProtectionControl` removes a user protection
  only through its confirmation dialog, which sends `confirm_removal: true`. Hooks:
  `useImpactDialog` (one dialog per page:
  a button may vanish once its action is done, the dialog stays to show the result; detail pages go
  to `/trash` after a permanent deletion) and `useItemSelection` (selected records by id, across
  pages and refreshes). `utils/lifecycle.ts` decides the offered actions; the API decides again.
- **Slots, not imports.**
  - `ProjectsTable`/`ProjectsList` take `selection` and `renderBadges`.
  - `ScansTable`/`ScansList` take `selection`, `renderBadges`, `toolbar`, `includeArchived`, `closedReason`.
  - `ProjectScans` takes the same plus `bulkActions`. It renders no "Tạo scan" button: since the redesign
    (2026-12-16) that is the project header's action, on every tab.
  - `SnapshotsTable`/`ProjectSources` take `renderBadges`, `renderActions`, `toolbar`, `includeArchived`,
    `closedReason`.
  - Routes fill them.
- **URL state.** `/projects?state=archived|trashed` (absent: in use), `/scans?include_archived=true`,
  `/trash?page=`. The project tabs' "Hiện bản/lượt quét đã lưu trữ" toggles are local state. Hooks
  send `state`/`include_archived` only when set, so the default query keys are unchanged.
- **Mocks.** `testing/mocks/data-state.ts` computes effective states as the backend does (a record
  keeps its own timestamps: a project in its fields, a snapshot or scan in `lifecycle`);
  `handlers/data.ts` serves `/data/*` and the protection, with the backend's messages; the project,
  snapshot and scan list handlers honour the states.
- **Tests:** `tests/integration/data-management/` (impact dialog, protection, bulk on the project
  list, trash restore and typed purge confirmation, scan list toggle and bulk trash, scan page banner).
  Against the complete stack: `tests/e2e/data-management-full-stack.spec.ts` (bulk trash with a
  protected project refused, typed purge from the trash page).
- **Test data stays out of the demo.** Every full-stack spec that writes calls
  `demoStackRefusal` (`tests/e2e/support/stack-guard.ts`, unit test `tests/unit/stack-guard.test.ts`)
  and is skipped on loopback hosts (normalised: `localhost.`, `127.x`, `[::1]`, `[::]`, v4-mapped)
  at ports 5173/8000 unless `FULL_STACK_ALLOW_DEMO=1`; and in `test.beforeAll` it calls
  `refuseResearchData`, which pages through `GET /projects?state=active|archived` and fails the suite
  before anything is written when a project has the `research` protection or the API cannot be asked,
  unless `FULL_STACK_ALLOW_RESEARCH_DATA=1` (a copy of the demo data, e.g. the rehearsal stack `st-rehearsal`). Specs that create
  projects delete them in `afterAll` through the data-management API. `tests/e2e/demo-smoke.spec.ts`
  (`DEMO_SMOKE_URL`) is the only spec meant for the demo: it aborts every request other than GET/HEAD
  and fails if one was attempted. The three read-only full-stack specs (`path-traversal-ledger`,
  `review-scope`, `scan-compare`) open stored scans and may point at the demo.

### Evidence-state block on the unit page (trial integration, 2026-12-01)

`features/scans/components/filter-assumptions.tsx` (query `features/scans/api/get-unit-assumptions.ts`) is shown in the
unit detail sheet only for a filtered unit. It reads `GET /scans/{scan_id}/units/{unit_id}/assumptions` and shows the
state **derived at read time from the stored record**: one of three states or none, the typed assumptions, the gaps and
what the rule did not assess. It is a transparency change, not an accuracy change: word it so. "Conditional" is an upper
bound and "not enough evidence" a lower bound; "not enough evidence" never means the unit is vulnerable, and the page
shows the contradiction "filtered although the evidence is not enough" without resolving it. It also says when the
run was partial and names the files that run did not analyse (`partial_run`, `unanalysed_files`). Tests:
`tests/integration/scans/filter-assumptions.test.tsx` (mocked HTTP).

## Architecture rules

These are enforced by `tests/architecture.test.ts`; `npm test` fails on a violation.

1. **Unidirectional flow: shared → features → app.**
   `components`, `config`, `hooks`, `lib`, `types`, `utils` never import from
   `@/features/*` or `@/app/*`. Features never import from `@/app/*`.
2. **No cross-feature imports.** `features/a` never imports `features/b`.
   Compose features in `app/routes/*` instead. If a shared layout needs
   feature UI, pass it in as a slot — see `DashboardLayout`'s `sidebarFooter`,
   which `app/routes/root.tsx` fills with `health`'s `SystemStatusIndicator`.
3. **Absolute imports.** Always `@/…`; never relative (`./`, `../`).
4. **Production code never imports `@/testing`**, except the dev-only MSW
   bootstrap in `main.tsx`.
5. **Colocate.** Code used by one feature lives in that feature; code used by one
   route lives in or next to that route file. Promote to shared only on second use.

## API layer

- All HTTP goes through `@/lib/api-client` (`api.get`, `api.post`). It adds the
  `/api/v1` prefix from `env.API_URL`, a 15 s timeout, JSON handling, and turns
  every failure into `ApiError` (`status` 0 = network). FastAPI `detail`
  messages (string or validation list) become the error message.
- **Types come from the backend.** Never hand-write response types; use
  `Schemas["ProjectRead"]` from `@/types/api`, re-exported as feature types
  (`features/projects/types`). After backend schema changes:

  ```bash
  cd backend && uv run python -m scripts.export_openapi ../frontend/openapi.json
  cd ../frontend && npm run gen:api
  ```

  CI fails if `openapi.json` differs from the running API or
  `api-schema.d.ts` differs from `openapi.json`.

- **One file per endpoint** in `features/<f>/api/`, named `get-x.ts`,
  `create-x.ts`, …, exporting:

  ```ts
  // features/projects/api/get-project.ts
  export function getProject(projectId: string, signal?: AbortSignal) {
    return api.get<Project>(`/projects/${encodeURIComponent(projectId)}`, {
      signal,
    });
  }

  export function getProjectQueryOptions(projectId: string) {
    return queryOptions({
      queryKey: ["projects", "detail", projectId],
      queryFn: ({ signal }) => getProject(projectId, signal),
    });
  }

  export function useProject({
    projectId,
    queryConfig,
  }: {
    projectId: string;
    queryConfig?: QueryConfig<typeof getProjectQueryOptions>;
  }) {
    return useQuery({ ...getProjectQueryOptions(projectId), ...queryConfig });
  }
  ```

  Mutations export the zod input schema, the fetcher, and
  `useX({ mutationConfig })` that updates or invalidates affected queries (see
  `create-project.ts`). Pass `signal` through so navigation cancels requests.

- Query keys: `[feature, "list" | "detail", params]`. Invalidate by prefix.
- Route loaders in `app/router.tsx` only _start_ fetches
  (`void queryClient.prefetchQuery(getXQueryOptions(...))`); they never await.
  Components own pending and error UI.

## State

- Server state: TanStack Query only. Never copy query data into `useState`.
- URL state: pagination, tabs and filters live in validated search params
  (`app/routes/**/search.ts`, zod with `.catch()` defaults) so links and reloads work.
- Component state: `useState` / `useReducer`. Lift only when siblings need it.
- Forms: React Hook Form + zod (`zodResolver`), fields built with shadcn `Field`
  components and `Controller`; see `create-project-dialog.tsx`.
- Theme: `next-themes`.
- **No global client-state library yet.** Zustand is the planned choice when
  state must be shared across features; do not add it before that need exists.

## Error handling

- Queries render errors in place with `QueryError` (with retry). A 404 gets its
  own "not found" state (`isApiError(error, 404)`).
- Mutations: the `MutationCache` in `lib/react-query.ts` toasts `error.message`.
  When a component shows the error itself (e.g. inside a form), set
  `meta: { handlesError: true }` so the user does not see it twice.
- Queries do not retry 4xx; transient failures retry twice.
- Render errors: `RouteErrorFallback` per route (router `defaultErrorComponent`);
  `MainErrorFallback` via `react-error-boundary` around the whole app.

## Design system (redesign of 2026-12-16)

The plan and its contract are in `../docs/plans/frontend-redesign.md`.

- **Tokens.** Tokens live in `src/index.css`:
  - cool neutrals, an indigo `primary`, and a sidebar that is dark in both modes;
  - Geist Variable for text and Geist Mono Variable for code, paths, hashes and IDs;
  - the four status tones `success`, `warning`, `serious` and `critical` (the dataviz status palette), used
    as `bg-success/10` and so on.
  - A tone never carries meaning alone: it always comes with a dot or icon and a text label, and text keeps
    the text colours.
- **Building blocks** (`components/common/`):
  - `PageHeader` (eyebrow, title, description, `meta` row, actions);
  - `StatTile` (headline number, tone, optional emphasis);
  - `SectionCard` (titled block, `id` for `SectionNav`, `flush` for edge-to-edge tables);
  - `ToneBadge` and `StatusDot`;
  - `TableFrame` (bordered table with a footer for paging; wide tables scroll inside it);
  - `FilterBar`, `DescriptionList`;
  - `SectionNav` (sticky table of contents of a long page; it never hides a section).
  - `StatTile` and `SectionCard` keep the `data-slot` names `card`, `card-title` and `card-description`. Tests
    and the full-stack specs find blocks by them.
- **Domain badges:**
  - `ScanStatusBadge` (the seven scan states, running pulses, label marked `data-status`);
  - `TierBadge` (P1 critical, P2 serious, P3 warning, P4 neutral, U dashed: no judgement);
  - `VerdictBadge` (the reviewer's verdict, dashed: a human record, not an analysis result).
- **Scan page.** Header, summary tiles, then a `SectionNav` over the sections:
  - units first, with one filter bar (`filter-controls.tsx`);
  - then CWE families, report, policy, review sheet, compare, data management and "Chi tiết kỹ thuật" (scan info
    and tool runs).
  - Status panels (`status-panel.tsx`) keep `role="alert"`.
  - The unit and SARIF sheets share `sheet-parts.tsx`; long paths break at `/ . _` (`breakable-text.tsx`).
- **Other shared parts:**
  - `components/errors/status-screen.tsx` (the 404 and route errors);
  - `features/health/components/service-icon.tsx`;
  - `features/data-management/components/purge-button.tsx`, the only solid red button: permanent deletion.
- **Layout.**
  - The content column (`SidebarInset`) has `min-w-0`, so wide tables scroll in their frame instead of
    widening the page.
  - On phones the sidebar is a sheet that closes once a link is chosen.
  - Content is at most 1440 px wide.
- **Contract.** A redesign or restyle keeps every visible text, `aria-label`, role, field label, route and
  search parameter that tests, the full-stack specs or the demo script use. You may add wrappers, headings and
  text. The deliberate wording changes of 2026-12-16 are listed in `../docs/plans/frontend-redesign.md` section 1.
  Playwright matches names as substrings, so a new name must not contain an old one (the close icons are "Thoát").

## UI components

- shadcn/ui (`radix-nova` style, Radix primitives, lucide icons) lives in
  `components/ui/`. Add components with `npx shadcn@latest add <name>` rather
  than writing them by hand. Treat these files as vendored: adjust via
  `className` at the call site; edit the file only for a deliberate app-wide change.
- Tailwind CSS v4 only; no CSS modules or inline style objects, except a computed width (a meter's fill).
  Use theme tokens
  (`text-muted-foreground`, `bg-card`, …) so light and dark mode both work.
  Merge classes with `cn()` from `@/lib/utils`.
- Composition over props: prefer `children`/slots to boolean or render props.
  Split a component when it has more than one job or a JSX block needs a name.
- Page files use `PageHeader` + content (see "Design system"); page-level empty states use
  `<Empty className="flex-none …">` so they do not stretch to full height.
- Accessibility: every control has an accessible name; icon-only buttons get
  `aria-label`. `SidebarInset` already renders `<main>` — do not add another.

## Product honesty

Render projects, health and scan data from the implemented backend endpoints.
For a capability the backend does not support, show "—" with an explanation. The
`NotImplemented` placeholder was removed in the redesign: since 2026-12-14 no page needed it.
**Never render sample, placeholder or fake scan data**, and never
imply a missing CodeQL result proves code safe. MSW mock data exists only in
tests and the opt-in dev mock mode.

## Testing

- **Integration first.** Render the real app at a URL with `renderApp(path)`
  from `@test/support/test-utils` — real router, providers and API client — and
  assert what the user sees. Scope queries with `mainContent()` to skip the sidebar.
- **MSW for HTTP**, never mock `fetch` or modules. Default handlers in
  `testing/mocks/handlers/*` serve the in-memory `db` (reset before each test);
  seed with `db.projects = [makeProject({...})]`. Override per test with
  `server.use(http.get(...))`. Unhandled requests fail the test.
- Keep all test suites in `tests/`, separate from `src/`, grouped by workflow.
  Do not add colocated tests to app/routes, features, components, lib or utils.
- Unit tests belong in `tests/unit/` only when isolated algorithm edge cases or
  error/retry rules need focused coverage. Prefer integration tests for normal
  user/API behavior; do not duplicate the same scenario across test layers.
  E2E coverage is reserved for critical browser behavior (navigation/reload,
  browser controls, long-running updates), rather than repeating every MSW case.
- Query by role and label, interact with `user` from `renderApp`, and await
  `findBy*`/`waitFor` for anything async.
- Vitest discovers `tests/**/*.test.ts(x)`; Playwright discovers
  `tests/e2e/**/*.spec.ts` separately. Use `@/` for production imports and `@test/`
  for test support. Both are typechecked; test support is not bundled into the app.
- E2E uses `@playwright/test`, starts an isolated Vite server on :5174 and runs
  Chromium. Install it with `npm run test:e2e:install`, then `npm run test:e2e`.
  Retain traces/screenshots on failures and inspect with `npm run test:e2e:report`.
  Browser tests stub APIs at the HTTP boundary for deterministic UI workflows;
  they do not establish that the backend/worker stack passed E2E validation.
- Dev mock mode: `VITE_APP_ENABLE_API_MOCKING=true npm run dev` answers API
  calls in the browser with the same handlers (dev builds only).

## Git hooks

Husky lives at the repository root (`../package.json`, `../.husky/`); run
`npm install` there once to enable it.

- **pre-commit** — lint-staged with `lint-staged.config.js`: Prettier and oxlint on
  staged files, then `tsc -b` for the project. `openapi.json` is excluded via
  `.prettierignore` (it must stay byte-identical to the backend export).
- **pre-push** — `npm test` here and the backend suite.

Fix the cause instead of bypassing with `--no-verify`.

## Conventions

- Files and folders: `kebab-case` (`project-details.tsx`, `use-mobile.ts`).
- Components `PascalCase`; functions and variables `camelCase`; constants `UPPER_SNAKE_CASE`.
- Route components are named `XRoute` and exported by name for `lazyRouteComponent`.
- A component file exports components only (Fast Refresh); put constants,
  hooks and helpers in `types/`, `hooks/` or `utils/`.
- UI text is Vietnamese; code, comments and identifiers are English.
- Comments explain _why_, not what.
- `main.tsx` imports `@/lib/zod-config` first: zod runs jitless, so it never probes `new Function`
  under the Content-Security-Policy; schemas are built at import time, so the order matters
  (`tests/architecture.test.ts` checks it).
- Environment variables must be `VITE_APP_*` and declared in `config/env.ts`.
  Never put secrets or backend credentials in the frontend.
- Keep `lint` (oxlint) and `format` (Prettier) clean; do not disable rules inline
  without a comment explaining why.

## Adding a feature (checklist)

1. Backend endpoint exists → regenerate types (`gen:api`).
2. `features/<f>/types/index.ts` re-exports the generated types and constants.
3. `features/<f>/api/<verb>-<noun>.ts` per endpoint (fetcher, queryOptions, hook).
4. Feature components in `features/<f>/components/`.
5. MSW handlers in `testing/mocks/handlers/<f>.ts`, registered in `handlers/index.ts`.
6. Route file in `app/routes/`, registered in `app/router.tsx` with a
   `staticData.crumb`, path/label in `config/paths.ts`, nav entry in
   `components/layouts/app-sidebar.tsx` if it is top-level.
7. Integration test under `tests/integration/<feature>/`; `npm run check` passes.
8. For critical browser workflows, run `npm run test:e2e` and report its result.

## Not adopted (yet)

Deliberately absent for a local, single-user tool without auth: global state
library, auth/token refresh, Sentry, CDN deploy config, Storybook, Plop,
DOMPurify (no raw HTML is rendered — keep it that way). Add one only with a concrete need.
