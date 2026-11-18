# CWE-78 JavaScript/TypeScript held-out measurement of `command-injection-v0.4` (E7)

The independent measurement of rule G5 (the CodeQL construction-evidence pack
`rules/codeql/command-injection-evidence-js-v0.1/`) on GitHub Security Advisories for npm packages
(CWE-78 and CWE-77) that the project had never used. Each case is the pre-patch commit and the fix
commit of one advisory; each snapshot was scanned once through the application with profile
`command-injection-v0.4`. The study was run in `artifacts/cwe78-js-eval/ghsa/` and copied here. The
copies hold no third-party code: the clones, archives, fix diffs and the labeling packets (which
quote the scanned code) are left out.

Results, in Vietnamese: [`docs/thesis/chuong-3-thuc-nghiem.md` §3.3.5](../../../docs/thesis/chuong-3-thuc-nghiem.md).

## Order of work

| Step | When | Files |
|---|---|---|
| Protocol, labeling guide and every script hashed | 2026-11-17T17:35:32Z, before any advisory was fetched | `FREEZE.json` (own files, profile files, pack files, application tree `b763e9d5` on `5dd6590`, worker and API images) |
| Advisories fetched, inventory, cases | after the freeze | `advisories/`, `candidates.json`, `project-tables.json`, `build-log.json`, `cases.json`, `build.log` |
| Known sites labeled from advisory and fix only | before any scan | `labels/sites-*.json`, `sites.json`, `sites-agreement.json` |
| 80 snapshots scanned once | after the site labels | `runs/`, `runs/run.log`, `runs-stdout.log` |
| Call spans and the diagnostic pass | after the scans | `spans.json`, `locate-spans.log`, `diagnostics.json`, `diagnose.log` |
| Candidates labeled from code-only packets | after the scans | `candidate-selection.json`, `labels/candidates-*.json`, `candidate-labels.json` |
| Scoring | last | `score.json`, `tables.md` |
| Figures `score.py` does not compute (sink split, diagnostics, wrong-merge re-reading, scan time, case counts, patched sites) | after scoring, not frozen | `figures.py`, `figures.json` |

Deviations from the protocol: `PROTOCOL-CWE78-JS-DEVIATIONS.md` (D1 labelers used read-only `git log`;
D2 a failed scan is named `other_profile` by `score.py`; D3 the JavaScript sink locator failed four
scans; D4 `locate_spans.py` was run through `locate_spans_tolerant.py`; D5 the site-label review on the
10 cases labeled twice, `site-review/`; D6 the wrong-merge check re-read by each alert's sink location).

## Rebuild

From the repository root, without the runs' archives or clones:

```powershell
python -X utf8 -I experiments/evaluation/cwe78-js-ghsa-v0.4/score.py --json <out>/score.json
python -X utf8 -I experiments/evaluation/cwe78-js-ghsa-v0.4/tables.py <out>/score.json
python -X utf8 -I experiments/evaluation/cwe78-js-ghsa-v0.4/site-review/site_review.py score
python -X utf8 -I experiments/evaluation/cwe78-js-ghsa-v0.4/figures.py --json <out>/figures.json
```

`experiments/tests/test_cwe78_js_ghsa_bundle.py` checks every frozen copy against `FREEZE.json`, the
pinned profile and pack files in the repository against the same record, and that `score.py` run on a
copy of this folder reproduces `score.json` byte for byte, and that `figures.py` reproduces `figures.json`.

## Not reproducible from this folder

Fetching advisories, building cases, scanning, the diagnostic pass and the span locator need the
network, the clones and archives, and the worker image of `FREEZE.json` (tagged locally as
`security-triage-worker:v04-measure`). Labels were made by AI
assistants (`LABELING.md`); the user accepted the orchestrating assistant's adjudication of the site
labels as the reviewer's (D5).
