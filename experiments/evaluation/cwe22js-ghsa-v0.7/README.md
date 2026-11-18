# CWE-22 JavaScript/TypeScript of `multi-cwe-v0.7`: development data and held-out measurement

The study behind the experimental family `path-traversal-js` (member `path-traversal-js-v0.1`, the
standard CodeQL queries `js/path-injection` and `js/zipslip`) in the composite profile `multi-cwe-v0.7`.
Cases are GitHub Security Advisories for npm packages (CWE-22, CWE-23, CWE-36) that the project had never
used, split by repository before any code was read: development, held out, and a sealed reserve. Each case
is the pre-patch commit and the fix commit of one advisory. The study was run in `artifacts/cwe22js-eval/`
and copied here. The copies hold no third-party code: the clones, archives, fix diffs and the labeling
packets (which quote the scanned code) are left out.

Results, in Vietnamese: [`docs/thesis/chuong-3-thuc-nghiem.md` §3.3.6](../../../docs/thesis/chuong-3-thuc-nghiem.md)
and [`docs/plans/multi-cwe.md` §28](../../../docs/plans/multi-cwe.md).

## Order of work

| Step | When | Files |
|---|---|---|
| Inventory rule, split rule and the three inventory scripts hashed | 2026-11-18T02:14:22Z, before any advisory was fetched | `ghsa/FREEZE-INVENTORY.json`, `ghsa/PROTOCOL-INVENTORY.md` |
| Advisories fetched, inventory, cases of both splits | after the first freeze | `ghsa/advisories/`, `ghsa/candidates.json`, `ghsa/project-tables.json`, `ghsa/build-log-*.json`, `ghsa/cases-*.json` |
| Known sites of the development split labeled from advisory and fix only; at the same time, standalone CodeQL with the two pinned queries in the worker image | after the first freeze | `ghsa/labels/sites-dev-*.json`; `dev/dev_run.py`, `dev/dev-run-*.json` |
| Development units labeled from code-only packets; recurring-form criterion applied | after the development run | `dev/labels-dev-A-*.json`, `dev/unit-keys.json`, `dev/dev_score.py`, `dev/dev-score.json`, `dev/PATTERN-DECISION.md` |
| Measurement protocol, labeling guide, scripts, profile files, standard queries, application tree and images hashed | 2026-11-18T03:03:59Z, before any held-out code was read | `ghsa/FREEZE.json`, `ghsa/PROTOCOL-CWE22-JS.md`, `ghsa/LABELING.md` |
| Known sites of the held-out split labeled (labeler 1 on every case, labeler 2 on the first 8) | before the held-out scans | `ghsa/labels/sites-held_out-*.json`, `ghsa/sites-held_out.json`, `ghsa/sites-held_out-agreement.json` |
| Development split scanned once through the application with `multi-cwe-v0.7` | from 02:54:59Z, with the `run_scans.py` frozen at 03:03:59Z | `ghsa/runs-development/` (manifest, report, SARIF, scan id; `run.log`) |
| Held-out split scanned once through the application with `multi-cwe-v0.7` | 03:20:48Z to 04:35:24Z, after the held-out site labels | `ghsa/runs-held_out/`, `ghsa/runs-held_out-stdout.log` |
| Held-out units labeled from code-only packets (A on every unit, B on every fifth by hash order) | after the scans | `ghsa/unit-selection-held_out.json`, `ghsa/labels/units-held_out-*.json`, `ghsa/unit-labels-held_out.json`, `ghsa/unit-agreement-held_out.json` |
| Scoring | last | `ghsa/score-held_out.json`, `ghsa/score-development.json` |

Controls of the integration, on unlabeled development sources (not GHSA): `compare_v07.py` and
`compare-v07.*` (the five earlier families of `v0.7` equal the `v0.6` baseline on 9 sources),
`compare_standalone.py`, `standalone_codeql_pt.sh`, `compare-standalone.json` (the family's alerts equal
CodeQL run alone on the same bytes), `pt_faults.py`, `pt-faults.*`, `fault/` (faults injected into the
family's pass on the real stack), `dev-input/six-families/` (the synthetic six-family input).

Deviations from the protocol: `ghsa/PROTOCOL-CWE22-JS-DEVIATIONS.md` (D1 two application units can share one
line, so the score reports units and places; D2 why the family's pass was partial on `erxes` and `vite`, read
from the raw SARIF after scoring; D3 labeler A worked in three sessions; D4 the development scans started
before the second freeze, with the frozen script and images). Figures `score.py` does not compute (the three
cases outside the primary table, per-case hits, reasons of the safe units): `ghsa/figures.py`,
`ghsa/figures.json`, written after scoring and not frozen.

## multi-cwe-v0.8 acceptance (`v08-acceptance/`)

`multi-cwe-v0.8` makes CWE-22 one family (`path-traversal`) with a member per language: `path-traversal-v0.2`
for Python and `path-traversal-js-v0.2` for JavaScript/TypeScript (the queries of `path-traversal-js-v0.1`).
It was not measured on the held-out split again. Every held-out figure above is of `multi-cwe-v0.7`. The
acceptance compares v0.8 with v0.7 on development data and on stored outputs:

| File | What it checks | Result |
|---|---|---|
| `compare-v08.*`, `compare-v08-split.*` (`compare_v08.py`) | Nine unlabeled development sources, a Python-only and a JavaScript-only input: other families, Python CWE-22, JavaScript CWE-22 (rule, place, message, raw SARIF result of every alert, decision) and one CWE-22 family in scan and report | 11/11 pass |
| `compare-v07-new-image.json` | v0.7 on the new code equals v0.7 as measured (six-family input, six families) | equal |
| `compare-dev-v08.json` (`run_scans_v08_dev.py`, `compare_dev_v08.py`, `raw_sarif_in_worker.py`), `runs-development-v08/` | The 8 development snapshots with JavaScript CWE-22 alerts: 41 candidates, exported and raw SARIF | 8/8 pass |
| `pt-faults-v08.*` (`pt_faults_v08.py`) | A JavaScript CWE-22 run that fails, exits non-zero or reports incomplete: the Python CWE-22 run and the other families equal the clean scan and are still exported | 4/4 pass |
| `stored-v07-reads.json` (`stored_v07_reads.py`) | The 108 stored v0.7 scans open and export through the new API; SARIF equal, report equal apart from added keys | 108/108 |
| `replay-held_out*.json` (`replay_v08_in_api.py`, `replay_compare.py`) | A check on stored outputs, not a measurement: the units of the 50 held-out scans rebuilt from their raw SARIF as v0.7 and as v0.8 | 72 units, equal; 0 filtered |
| `form-summary.json`, `mixed-summary.json`, `partial-summary.json` | Playwright on the full stack (`frontend/tests/e2e/multi-cwe-v08-full-stack.spec.ts`), rerun with the corrected manifest | 3/3 pass |
| `compare-v08-final.*` | The six-family input scanned with the corrected manifest (`94e1a0fb…`; the acceptance above ran on `28152d5a…`, which differs by one sentence of `COMPOSITION.md`) | pass |
| `one-family-*.json`, `parity.json`, `negative-control.json`, `make_expected_one_family.py` | The CI job `scan-parity` run locally: `curling` without a profile (API default), `pygoat` and `visionmedia/send` with `multi-cwe-v0.8` against the expected alerts of `experiments/diagnostics/expected/`, the six-family scan by ID; the expectations of `send` against the `pygoat` scan must fail | 4/4 pass; negative control fails as designed. CI itself has not run |

These need the running stack and the stored scans; the test of this folder checks that the stored records
say what the thesis cites.

## Rebuild

From the repository root, without the runs' archives or clones:

```powershell
$b = "experiments/evaluation/cwe22js-ghsa-v0.7/ghsa"
python -X utf8 -I "$b/score.py" held_out --sites "$b/sites-held_out.json" --units "$b/unit-labels-held_out.json" --json <out>/score-held_out.json
python -X utf8 -I "$b/score.py" development --sites "$b/sites-development.json" --units "$b/unit-labels-development.json" --json <out>/score-development.json
python -X utf8 -I experiments/evaluation/cwe22js-ghsa-v0.7/dev/dev_score.py
python -X utf8 -I "$b/figures.py" --json <out>/figures.json
```

`experiments/tests/test_cwe22js_ghsa_bundle.py` checks the copies against both freeze records, the pinned
profile files in the repository against `FREEZE.json`, every stored scan file against its manifest, that
the held-out scans started after the second freeze on the pinned bytes, that the splits share no
repository, and that the scorers and `figures.py` run on a copy of this folder reproduce the stored files.

## Not reproducible from this folder

Fetching advisories, building cases, scanning and labeling need the network, the clones and archives,
and the images of `FREEZE.json` (tagged locally as `security-triage-worker:v07-measure` and
`security-triage-api:v07-measure`). Labels were made by AI assistants (`ghsa/LABELING.md`); the user
accepted AI labels and the orchestrating assistant's adjudication as the reviewer's.
