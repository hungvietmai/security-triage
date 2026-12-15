> **Defence scenarios (2026-11-17):** the two flows for the thesis defence are the last two sections of
> this file. The other sections are dated records of earlier demonstrations.
>
> **Building the demonstration stack (2026-12-01):** [demo-build.md](demo-build.md) and
> [build_demo_stack.py](build_demo_stack.py) build it from one identified commit under its own Compose
> project, record tool versions and image IDs, and describe the live scan and the pre-recorded fallback.
>
> **Addresses (2026-12-15):** the sections below use the Compose defaults `localhost:5173` (UI) and `:8000`
> (API) of a stack started from a checkout. The frozen defence demo (project `st-defence`) holds the stored
> scans named here and runs on `127.0.0.1:5180` and `:8080`; only read-only steps may point at it. See
> [kich-ban-trinh-dien.md](kich-ban-trinh-dien.md) and [../van-hanh.md](../van-hanh.md) section 5.

# Real-stack demo: scanning curling@0.2.0 from the UI

**Complete stack, no mocked HTTP.** The built frontend (nginx) calls the real API;
the Celery worker downloads `curling@0.2.0` from the npm registry, verifies its
registry integrity, and runs the pinned Semgrep 1.178.0 and CodeQL 2.27.1 with the
`command-injection-v0.1` profile, which the script picks in the form (since 2026-11-25 the form's default
is `multi-cwe-v0.21`, the standard scan mode, after `multi-cwe-v0.19` from 2026-11-24, `multi-cwe-v0.18` from 2026-11-23 and `multi-cwe-v0.12` from 2026-11-20; the API's default is still `command-injection-v0.1`). This is separate from the Playwright suite in
`frontend/tests/e2e/`, which uses HTTP fixtures and never runs the backend.

Recorded 2026-10-08 on commit `a73aefb` (Windows host, Docker Desktop). The scan
reached `completed` with one **P1** unit: `lib/curl-transport.js:56`,
`child_process.exec`, argument role `shell_command`, decision `D20_STRONG`,
from six CodeQL alerts (no Semgrep alert). The snapshot SHA-256
`e0e90a2e446bc82282a12b70e21e02cebe7652a93d4259a78adc06e5f1126f54` is the archive
the experiment CLI pins, with provenance `publisher_verified`.

| Screenshot | Shows |
| --- | --- |
| [curling-scan-units.png](curling-scan-units.png) | Scan status, snapshot provenance, tool runs, per-priority counts and the P1 unit |
| [curling-unit-evidence.png](curling-unit-evidence.png) | Unit detail: decision, reason, matched conditions, unknowns, predicate values |
| [curling-unit-trace.png](curling-unit-trace.png) | CodeQL message and data-flow trace from `connOptions` (line 64) to the shell command |

## Reproduce

From the repository root, start the stack, then drive the UI with
[real-stack-demo.mjs](real-stack-demo.mjs) from a container on the Compose network:

```bash
docker compose up --build -d --wait --wait-timeout 600
docker run --rm --ipc=host --network security-triage_default   -v "$PWD/docs/demo:/demo:ro" -v "$PWD/artifacts/demo:/out"   -e BASE=http://frontend -e OUT=/out node:24 bash -c   "mkdir /w && cd /w && npm init -y && npm i playwright@1.64.0    && npx playwright install --with-deps chromium    && cp /demo/real-stack-demo.mjs . && node real-stack-demo.mjs"
```

The script creates a project, requests a scan of `curling` `0.2.0` in the form,
waits for the units table (up to 20 minutes), and writes the three screenshots.
The first run took about 2.5 minutes; this recorded run took 28 seconds.

`curling@0.2.0` is the frozen development pair `secbench-curling-0.2.0`, which already
has recorded prior exposure (it is the long-standing development and CI parity case).
This demo adds no new scanner exposure for any held-out or previously unscanned pair,
and it is a demonstration, not a test: the test suites and Playwright fixtures still
never scan research pairs.

---

# Real-stack demo: merging, filtering and the before/after report

**Complete stack, no mocked HTTP.** [adjudication-demo.mjs](adjudication-demo.mjs) opens two
scans the worker already finished and checks, in a real browser, what the thesis demonstration
needs to show. It starts no scanner and fails if the page shows anything other than the
expected values.

Recorded 2026-11-14 on the working tree after commit `1d581a6` (Windows host, Docker Desktop,
Chromium via Playwright on the host, application at `http://localhost:5173`).

| Scan | Profile | Source (development data) |
| --- | --- | --- |
| CWE-78 | `command-injection-v0.2` | `OWASP-Benchmark/BenchmarkPython@f129148`: 51 alerts, 20 candidates, 2 filtered |
| CWE-22 | `path-traversal-v0.2` | `pipecat-ai/pipecat@7519c26`: 3 alerts, all filtered by safety evidence |

| Screenshot | Shows |
| --- | --- |
| [adjudication-scan-overview.png](adjudication-scan-overview.png) | Scan page: main review list and filtered list counts, units table, before/after report |
| [adjudication-merged-candidate.png](adjudication-merged-candidate.png) | One unit holding the alerts of Bandit, CodeQL and Semgrep for the same call |
| [adjudication-single-tool-kept.png](adjudication-single-tool-kept.png) | A call only Bandit reported (`BenchmarkTest00899`, a true positive): kept, with the reason no evidence refutes it |
| [adjudication-filtered-list.png](adjudication-filtered-list.png) | The "Đã gạn" list: two candidates and the rule that filtered each (Semgrep's dead-branch evidence for `01097`, CodeQL's safety evidence for `01098`) |
| [adjudication-filtered-detail.png](adjudication-filtered-detail.png) | A filtered unit reopened: decision, the evidence of both rules it satisfied and its original alerts |
| [adjudication-report.png](adjudication-report.png) | Before/after report: stages, each tool's contribution, filter rules, step timings |
| [adjudication-cwe22-reopened.png](adjudication-cwe22-reopened.png) | A CWE-22 alert removed by safety evidence, reopened from the filtered list |

The script also downloads both exports from the page and checks them: the JSON report has
18 main-list and 2 filtered candidates; the merged SARIF log keeps all 51 alerts and marks only
the 6 alerts of the two filtered candidates as suppressed.

## Reproduce

Start the stack, scan the two sources once (they are development data; see
[experiments/evaluation/collect_development.sh](../../experiments/evaluation/collect_development.sh)),
then pass the two scan IDs to the script. With the frontend's Playwright and Chromium on the
host:

```bash
docker compose up --build -d --wait --wait-timeout 900
python experiments/evaluation/collect_report.py /tmp/owasp command-injection-v0.2 github \
  OWASP-Benchmark BenchmarkPython f1291485808b66e20ddb6b01b10dc71b3df8c8ba
python experiments/evaluation/collect_report.py /tmp/pipecat path-traversal-v0.2 github \
  pipecat-ai pipecat 7519c26ac5508573c35fa3a9c4717b013993d129

cd frontend && npm run test:e2e:install
BASE=http://localhost:5173 OUT=../artifacts/demo-adjudication \
  SCAN_CWE78=<scan_id in /tmp/owasp/report.json> \
  SCAN_CWE22=<scan_id in /tmp/pipecat/report.json> \
  node --input-type=module - < ../docs/demo/adjudication-demo.mjs
```

The script is piped to Node so that `playwright` resolves from `frontend/node_modules`.
This is a demonstration on development data, not an evaluation: the numbers it checks are
the ones recorded in the thesis draft's `chapter-3-results.md` (removed from the handover branch on 2026-12-16).

## JavaScript matching and the constant-command filter (profile v0.3)

**Complete stack, no mocked HTTP.** [js-matching-demo.mjs](js-matching-demo.mjs) opens two
scans the worker finished with profile `command-injection-v0.3` and fails if the page shows
anything else than expected. Both packages are development data.

| Step | Package | What the page shows | Screenshot |
|---|---|---|---|
| Matching | `kill-process-by-name@1.0.5` | Two calls through a two-step alias (`var exec = childProcess.exec`), each with the alerts of CodeQL and ESLint; nothing unmatched. With v0.2 all four alerts were unmatched (queue U) | [js-matching-scan.png](js-matching-scan.png) |
| Decision: kept | same | The call stays in the main review list; the original alerts of both tools are listed | [js-matching-kept-detail.png](js-matching-kept-detail.png) |
| Decision: filtered | `arpping@2.0.0` | One call, reported by ESLint only, is in the filtered list with rule G4 | [js-filtered-list.png](js-filtered-list.png) |
| Reopen | same | The decision shows the evidence rule, the span of the call and the hash of the rule file; the original alert is still there | [js-filtered-detail.png](js-filtered-detail.png) |

```bash
cd frontend
BASE=http://localhost:5173 OUT=../artifacts/demo-js-matching \
  SCAN_KEPT=<scan_id in experiments/evaluation/js-matching-v0.3/inputs/kill-process-by-name_1.0.5/report.json> \
  SCAN_FILTERED=<scan_id in .../inputs/arpping_2.0.0/report.json> \
  node --input-type=module - < ../docs/demo/js-matching-demo.mjs
```

Run on 2026-11-15: all five steps passed. The scan IDs exist only in the local database; scan
the two packages again with profile v0.3 to reproduce.

---

# Defence scenarios (2026-11-17)

Two flows for the thesis defence, both on the complete stack (nginx → API → worker → PostgreSQL →
object store), both on local data, neither scanning a labeled or held-out source. Flow 1 shows the
extension to five weakness families (`multi-cwe-v0.6`); flow 2 shows the main evaluation scenario,
CWE-78 from raw alerts to merged candidates, filtering reasons and the before/after report.

Common setup, from the repository root (Docker Desktop on Windows: run the shell commands from Git
Bash with `MSYS_NO_PATHCONV=1`, so that container paths such as `/tmp/demo` are not rewritten):

```bash
docker compose up --build -d --wait --wait-timeout 900
cd frontend && npm ci && npm run test:e2e:install && cd ..
```

The scripts below are piped to Node from `frontend/`, so that `playwright` resolves from
`frontend/node_modules`. Each prints one line per step and ends with `all checks passed`, or with
`FAILED at "<step>"` and a non-zero exit code.

## Flow 1: one scan, five weakness families, SARIF export (`multi-cwe-v0.6`)

| | |
|---|---|
| Input | [five-families/](five-families/): ten synthetic files (Python, JavaScript, TypeScript) written for the five-family checks of plan section 26; never executed. Packed by the seed script, the snapshot SHA-256 is always `60b11e05f9c65c0dc5d018f090d305f3681ac92fbc788ea6105bfcddbfeece85` |
| Configuration | Profile `multi-cwe-v0.6`: members `command-injection-v0.3` (CWE-78), `path-traversal-v0.2` (CWE-22), `sql-injection-v0.3` (CWE-89), `cross-site-scripting-v0.1` (CWE-79), `ssrf-v0.1` (CWE-918) |
| Scripts | [seed_local_scan.py](seed_local_scan.py) (inside the API container: snapshot + scan through the real queue; the scan form only takes GitHub and npm sources); [multi-cwe-v06-demo.mjs](multi-cwe-v06-demo.mjs) (waits for the scan, then checks the API and the page) |

```bash
D=/tmp/demo   # use a new folder name for each rehearsal on the same container
docker compose exec -T api mkdir -p $D
docker compose cp docs/demo/five-families api:$D/five-families
docker compose cp docs/demo/seed_local_scan.py api:$D/seed_local_scan.py
docker compose exec -T -e PYTHONPATH=/app api python $D/seed_local_scan.py \
  "Demo năm nhóm (dữ liệu tổng hợp)" $D/five-families -- multi-cwe-v0.6
# prints {"project": …, "snapshot_sha256": "60b11e05…", "scans": {"multi-cwe-v0.6": "<scan_id>"}}

cd frontend
BASE=http://localhost:5173 OUT=../artifacts/demo-v06 SCAN_V06=<scan_id> \
  node --input-type=module - < ../docs/demo/multi-cwe-v06-demo.mjs
```

What to show, in the order the script checks it:

| Step | On the page | Expected | Screenshot |
|---|---|---|---|
| 1 | Scan status | `completed`, profile `multi-cwe-v0.6`, snapshot `60b11e05…` | — |
| 2 | Table "Nhóm phân tích của lượt quét" | Five rows in order CWE-78, CWE-22, CWE-89, CWE-79, CWE-918, each with its member profile and `python: completed` / `javascript: completed` for each language it covers; list buttons "Danh sách rà chính: 45" and "Đã gạn: 1" | [v06-scan-overview.png](v06-scan-overview.png) |
| 3 | Family filter CWE-918 | 11 units, all in "Danh sách rà chính" with "Chưa đủ bằng chứng" (detected and kept, never filtered); a unit names the pass `codeql-ssrf` | [v06-ssrf-unit.png](v06-ssrf-unit.png) |
| 4 | List "Đã gạn" | One unit, of family CWE-78, with its rule and original alerts | [v06-cwe78-filtered.png](v06-cwe78-filtered.png) |
| 5 | Region "Báo cáo trước–sau", table "Trước–sau theo nhóm phân tích" | One row per family; report stages: 46 units, 45 in the main list, 1 filtered | [v06-report.png](v06-report.png) |
| 6 | Links "Tải báo cáo JSON", "Tải SARIF hợp nhất" | SARIF 2.1.0 with all 83 stored alerts (CWE-78 25, CWE-22 6, CWE-89 34, CWE-79 7, CWE-918 11; the CWE-22 count includes 3 evidence-query results); only the 2 alerts of the filtered CWE-78 candidate carry `suppressions` | — |

Per-family units: CWE-78 9 (1 filtered), CWE-22 3, CWE-89 16, CWE-79 7, CWE-918 11.

Files copied with `docker compose cp` belong to root, so the API user cannot delete them, and copying
into a folder that already exists nests the copy (`five-families/five-families`). Hence a new folder
name for each rehearsal on the same container.

**Run on 2026-11-17** (commit `4308d21`, worker image `272b8a94`, API image `63555a77`), twice, each
with a new snapshot of the same input:

| Run | Scan | Duration | Result |
|---|---|---|---|
| 1 | `12f30eb8-8536-4b6a-9bce-e2a05ceca5e0` | about 65 seconds | **all six steps passed**; 83 SARIF results, 2 suppressed |
| 2, with the commands as above (`D=/tmp/demo-rerun`) | `1f9fc7a3-6c6a-48fd-b0bd-f0702a52e05e` | about 65 seconds | **all six steps passed**; 83 SARIF results, 2 suppressed |

Outputs (JSON report, SARIF, summary, screenshots) are in `artifacts/demo-2026-11-17/flow1/` and
`flow1-rerun/` (not tracked). The four screenshots above are from run 1.

## Flow 2: CWE-78, from raw alerts to merged candidates, filtering and the before/after report

| | |
|---|---|
| Input | The stored scans of the earlier "merging, filtering and the before/after report" demo: CWE-78 on `OWASP-Benchmark/BenchmarkPython@f129148` (development data, scan ID in [experiments/evaluation/inputs/owasp-benchmarkpython-v0.2/report.json](../../experiments/evaluation/inputs/owasp-benchmarkpython-v0.2/report.json)), and CWE-22 on `pipecat-ai/pipecat@7519c26` ([pipecat-cwe22-v0.2/report.json](../../experiments/evaluation/inputs/pipecat-cwe22-v0.2/report.json)). No scanner runs |
| Configuration | `command-injection-v0.2` (CWE-78, the configuration of the before/after table of thesis Chapter 3) and `path-traversal-v0.2` (CWE-22) |
| Script | [adjudication-demo.mjs](adjudication-demo.mjs) |

```bash
cd frontend
BASE=http://localhost:5173 OUT=../artifacts/demo-cwe78 \
  SCAN_CWE78=1af4a4f5-2966-4ed3-8e7b-48fbb7ad6476 \
  SCAN_CWE22=4ac9f73e-887a-42ad-9c3e-d11a82184e55 \
  node --input-type=module - < ../docs/demo/adjudication-demo.mjs
```

On another machine the two scan IDs do not exist: scan the two commits once with
`experiments/evaluation/collect_report.py` (commands in the section above) and pass the new IDs.

| Step | Expected |
|---|---|
| Overview | Nothing hidden by default; "Danh sách rà chính: 22" units and "Đã gạn: 2" |
| Merged candidate | Seven P1 units; one unit holds the alerts of Bandit, CodeQL and Semgrep for the same call |
| Single tool kept | `BenchmarkTest00899` (only Bandit, a true positive) stays in the main list: no evidence refutes it |
| Filtering reason | The filtered list shows `01097` (Semgrep dead-branch evidence, G3) and `01098` (CodeQL safety evidence, G1); a filtered unit reopens with its rules, evidence and original alerts |
| Before/after report | 51 alerts of the detection tools → 24 units → 20 candidates → 18 in the main list, 2 filtered; the JSON export has the same stages; the SARIF keeps all 51 alerts and marks only the 6 alerts of the two filtered candidates as suppressed |
| CWE-22 | The 3 alerts removed by safety evidence are in the filtered list, not deleted, and reopen |
| Reload | The list in the URL survives a reload and the unit opens again |

**Run on 2026-11-17** (commit `4308d21`, API image `63555a77`): the first run stopped at "before/after
report": the report's row labels had been renamed by commit `4360121` ("Cảnh báo của các công cụ
phát hiện", "Đã gạn vì thỏa điều kiện gạn của nhóm"); the values were unchanged. After updating the
two labels in the script, **all seven steps passed**; exports 51 SARIF results, 6 suppressed. Outputs
in `artifacts/demo-2026-11-17/flow2/` (not tracked).

## Flow 3: the two CWE-89 Python scan modes on one commit, their comparison, and a CI job (2026-11-20)

| | |
|---|---|
| Input | `mem0ai/mem0@3a9fcdbec25febac83cdad423cce619a10ca0e69`: the commit before the fix of GHSA-7587-9684-52r6 (SQL injection in the Databricks vector store, `mem0/vector_stores/databricks.py`). Development data: it was scanned in the CWE-89 whole-repository round (plan section 32), so it is the demo commit, not evidence |
| Modes | **Standard** `multi-cwe-v0.12` (the form's default from 2026-11-20 to 2026-11-22): CWE-89 Python with CodeQL + Semgrep on one file selection, alerts merged by SQL call. **Deep review** `multi-cwe-v0.13`: also Bandit (B608/B610/B611; Bandit writes JSON, kept with the scan, converted to SARIF), and a B608 alert on the statement that builds a SQL string joined to the call that runs it. Every other family is the same in both. `multi-cwe-v0.9` is the measured deep-review profile (Bandit writing SARIF itself); on this commit it gives the same items. This flow keeps the pair of profiles it was recorded with; since 2026-11-24 the form's two modes are `multi-cwe-v0.19` and `multi-cwe-v0.20`, whose CWE-89 members are these |
| Product state | The working tree of branch `feat/multi-cwe-p2a` on 2026-11-20 (not committed yet). Images: worker `security-triage-worker:cwe89-modes-demo` (`0e25ef6f`), API `security-triage-api:cwe89-modes-demo` (`5b2dfe76`), frontend `security-triage-frontend:cwe89-modes-demo` (`4504fd78`); application code hash `123ea252` (the same hash inside both images and in the working tree) |
| Tools | [tools/triage_cli.py](../../tools/triage_cli.py) (standard library; talks to the API); `GET /api/v1/scans/{deep}/compare/{standard}`; [ci/security-triage-pr.yml](ci/security-triage-pr.yml) and [ci/run-local.sh](ci/run-local.sh) |
| Sample outputs | [cwe89-modes/](cwe89-modes/): `standard-summary.md`, `deep-summary.md`, `comparison.md`, `comparison.json`, `standard-report.sarif`, `deep-report.sarif` of the run below. The SARIF holds paths, regions and rule messages, no source text |

From the UI: create a scan with the default profile ("Quét thường"), then another of the same commit with "Rà sâu";
each scan page lists, per family and language, what ran ("đã chạy: …"). From the command line, both modes and the
comparison:

```bash
docker compose up --build -d --wait --wait-timeout 900
python tools/triage_cli.py modes --api http://localhost:8000 \
  --github mem0ai/mem0@3a9fcdbec25febac83cdad423cce619a10ca0e69 --output artifacts/cwe89-modes/demo-final2
# The steps of the CI job, with the job summary it would show written to a file
# (third argument: deep-review = both modes and the comparison, standard = the standard scan only):
bash docs/demo/ci/run-local.sh mem0ai/mem0@3a9fcdbec25febac83cdad423cce619a10ca0e69 artifacts/cwe89-modes/ci-local deep-review
```

| Step | Expected (run of 2026-11-19 at 19:14Z on the images above, scans `6e991c8c…` standard, `9b2b053d…` deep; the same counts as the run at 18:40Z on the acceptance images) |
|---|---|
| Standard scan | completed; CWE-89 Python ran `codeql-sql-injection`, `semgrep-sql-injection`; 30 items |
| Deep scan | completed; also `bandit-sql-injection` (step `report: json-to-sarif-v1`, raw JSON hash in `report_sha256`); 42 items |
| Comparison, CWE-89 Python | 30 → 42: 11 unchanged, **19 merged** (an item the standard scan had, with Bandit alerts added), **12 new** (only in deep review: the extra items to review); 31 new alerts; `invariant_holds` true; nothing missing |
| Other families | CWE-78, CWE-22, CWE-79, CWE-918: every item unchanged; families with no item in either scan are listed on one line |
| What Bandit adds | The known case: `databricks.py:497` (`DELETE … WHERE memory_id = '{vector_id}'`, run by `execute_statement`). Neither CodeQL nor Semgrep reports it; Bandit's B608 alert is the new item `8285b874…` |
| Trace to SARIF | That item's alert is result 19 of run 2 (`bandit-sql-injection`) of the deep scan's `report.sarif`; filtering the SARIF on `properties.securityTriage.unitKey == "8285b874…"` gives exactly that result. The merged item `mem0/memory/storage.py:85` lists its two Semgrep results (run 5, results 0 and 1, already in the standard scan) and the Bandit result it took in (run 2, result 1) |
| How the merge saves review | Of the 31 Bandit alerts, 19 join items the reader already had; only 12 become new items |
| Why each mode | Standard: fewer items, and enough where the SQL goes into a DB-API `execute` in the same function (10/10 such cases on independent repositories). Deep review: for SQL text that goes through a project wrapper or a library call with another name (here `execute_statement`); Bandit added every case it added in that way (4 of 18), at 1 015 extra items over 24 repositories (a lower bound: the round's deep scans used `multi-cwe-v0.9`, whose Bandit pass failed on datasette; counting its 60 new items, 1 075). Measured: [docs/plans/multi-cwe.md](../plans/multi-cwe.md), sections 32–33; thesis Chapter 3 §3.3.11 |

A step that does not complete shows in both places: the report row says it (for example "bandit-sql-injection (lỗi)"),
and the comparison marks the family and language `complete: false` and lists the step, its state, its error (for a
tool that crashed: its exit status and last stderr line) and, for a partial step, the files the tool could not
analyse. A family with no item keeps its row, so a failed step is never hidden. On real data: `simonw/datasette` with
`multi-cwe-v0.9`, where Bandit's own SARIF writer crashed (plan section 33.3); with `multi-cwe-v0.13` the same commit
gets all 110 Bandit alerts.

**CI job.** [ci/security-triage-pr.yml](ci/security-triage-pr.yml) is an example workflow, not under
`.github/workflows`: copy it into the repository to scan, set `TRIAGE_REPOSITORY` to the Security Triage repository and `TRIAGE_REF` to the commit to run
(the commit that holds this work, once it is committed). Every pull request gets the standard scan, its job summary
and its SARIF in code scanning; a pull request labelled `deep-review` also gets the deep scan and the comparison.
`run-local.sh` runs the same steps here: on 2026-11-19 the standard path wrote the job summary and a SARIF of 101
results in 5 runs (scan `76307f7e…`), and the deep-review path is the `modes` run above.

## Flow 4: comparing two large scans in the browser, down to the original SARIF result (2026-11-20)

What it shows: the comparison of two finished scans of one snapshot opens in a few tenths of a second even for a
large scan, gives the same answer every time, and every changed item leads to the exact result in the scan's
SARIF export. Stored scans only; nothing is scanned. Measurements and the fix: `artifacts/compare-perf/REPORT-COMPARE.md`
and `PERF-TABLE.md`; plan section 37.

**Before the fix.** For a single-profile scan the comparison's unit query did not join the assessments, so it crossed
every unit with every assessment of the same policy version in the database. On the stored cpython scan
(`d2e8300d…`, 618 units, `command-injection-v0.6`) compared with itself, that was 9 264 416 rows instead of 701: the
call ran out of memory after 283 s under a 3 GB limit, and inside the API it exhausted the Docker VM (engine errors
500, API unreachable). It also listed each alert once per such assessment.

**After the fix.** The same call takes 0.07–0.12 s over HTTP (0.22–0.35 s in process), five times in a row with the
same answer; the API's health probe stays under 0.05 s meanwhile and the API is never restarted.

| Step | What to do | What to see |
|---|---|---|
| 1. Large scan, compared with itself | Open `http://127.0.0.1:5173/scans/d2e8300d-0851-4255-9048-76486f548ec0`, type the same ID into "Mã lượt quét mốc", press "So sánh" | The page `/scans/d2e8300d…/compare/d2e8300d…` within a second. CWE-78 · Command injection, python: 618 / 618, 618 unchanged, 0 merged, 0 new, 0 removed, "Thiếu ở 10 bước" (the run was partial; the steps and the files their SARIF names are listed below the table) |
| 2. Reload | Reload the page two or three times | The same numbers each time |
| 3. Two modes of mem0 | Open `/scans/9b2b053d-23c9-43a0-88bc-ff7d7adbb628/compare/6e991c8c-4062-40ba-9a9d-2d4d47212766` (deep review `multi-cwe-v0.13` against the standard mode `multi-cwe-v0.12`) | CWE-89, python: 30 → 42 items, 11 unchanged, **19 merged**, **12 new**, 31 new alerts; every other family unchanged. The numbers are those of the stored demo report `artifacts/cwe89-modes/demo-final2/compare/comparison.json` (Flow 3) |
| 4. The published case | Under "Mới: chỉ lượt này có, phải rà thêm (12)", find the item `mem0/vector_stores/databricks.py:497` and press its "run 2, result 19" link | The side sheet "Kết quả SARIF gốc": tool pass `bandit-sql-injection`, rule B608, `mem0/vector_stores/databricks.py:497`, unit key `8285b874…`, the full result, and a button that downloads `report.sarif`. This is GHSA-7587-9684-52r6, site S1: the SQL that neither CodeQL nor Semgrep reports |
| 5. A merged item | Under "Đã gộp: mục cũ có thêm cảnh báo (19)", open `mem0/memory/storage.py:85` | Its Semgrep alerts "Đã có ở lượt mốc" and the Bandit alert "Mới", each with its own SARIF result |

The same checks run in the browser with `FULL_STACK_URL=http://127.0.0.1:5173
FULL_STACK_COMPARE_EXPECTED=../artifacts/compare-perf/e2e-expected.json npx playwright test scan-compare-full-stack`
(from `frontend/`). The branches that the stored pairs do not reach at scale (many merged, new and removed items in
one large pair) are covered by `backend/tests/workflows/scans/test_compare_large_pair.py`: 618 baseline units, 150
merged, 100 new and 18 removed, with a third scan of the same policy in the database.
