# Figures of the multi-family extension (`multi-cwe-v0.3` to `multi-cwe-v0.6`)

The thesis draft cited these figures in its section 3.3.4 (`docs/thesis/chuong-3-thuc-nghiem.md`, removed
from the handover branch on 2026-12-16):

- (a) the acceptance of the full five-family scan of `multi-cwe-v0.6`;
- (c) CWE-89: fewer review items through merging;
- (d) CWE-79: detection and its limits.

The CWE-918 measurement, (e), has its own folder: [cwe918-ghsa-v0.6](../cwe918-ghsa-v0.6/README.md).
The write-up is [docs/plans/multi-cwe.md](../../../docs/plans/multi-cwe.md), sections 21 to 26.

This folder keeps byte copies of the result summaries. The originals stay in `artifacts/`, which is
not tracked by Git. Each copy keeps its path under `artifacts/`, and `SOURCES.sha256` holds the
SHA-256 of every original at the time of copying (2026-11-17).

Not copied:

- the scanned snapshots, SARIF files and scan exports, because they contain third-party code;
- `cwe918-eval/ui-v06/pygoat.json`, the PyGoat interface scan. It holds snippets of PyGoat's code. Its
  hash is in `SOURCES.sha256`, and `check_figures.py --artifacts=DIR` checks its figure (16 units,
  26 SARIF results) on the machine that has it.

## Check the figures

From the repository root, with nothing but this folder:

```bash
python -X utf8 -I experiments/evaluation/multi-cwe-extension/check_figures.py
# on the machine that keeps the originals, also check them and the PyGoat interface scan:
python -X utf8 -I experiments/evaluation/multi-cwe-extension/check_figures.py --artifacts=artifacts
```

The script recomputes 43 figures from the copies and compares each with the value the thesis cites.
It prints one table row per figure and exits with 1 on any mismatch.
`experiments/tests/test_multi_cwe_extension_figures.py` checks the copies against `SOURCES.sha256` and
runs the script.

## What each file holds

| File | Measurement | Profile |
|---|---|---|
| `multi-cwe-p2b/measure.json` | E1 OWASP BenchmarkPython `sqli` (16 cases) and E2 Juice Shop (2 SQL sites; scan `partial`) | `multi-cwe-v0.3` |
| `cwe89-eval/sven-measure-file.json` | E3 SVEN, "file" variant, 174 pairs: review items with and without Bandit | `multi-cwe-v0.3` |
| `cwe89-eval/merge/measure.json` | E3 replay of the new merge on the 1,268 stored alerts, after deviation D1 | `multi-cwe-v0.4` |
| `cwe89-eval/merge/measure-frozen.json` | The same replay with the rule as frozen, before the D1 fix (322 and 775 review items) | `multi-cwe-v0.4` |
| `cwe89-eval/PROTOCOL-MERGE-DEVIATIONS.md` | Deviation D1 of the merge protocol: Bandit's `endLine` of multi-line strings | — |
| `cwe89-eval/merge/link-review.md` | Hand check of 60 links drawn at random from 102 (seed `20261116`) | `multi-cwe-v0.4` |
| `cwe79-eval/ossf-measure.json` | E4 OSSF CVE Benchmark, 49 cases, 87 commits; the CWE-79 family measured on 79 (labels not independent of CodeQL) | `multi-cwe-v0.5` |
| `cwe79-eval/semgrep-xss/score.json` | E5 60 npm advisories: CodeQL against CodeQL + Semgrep, the registered integration decision | `multi-cwe-v0.5` |
| `cwe79-eval/semgrep-xss/rules.json` | The 36 Semgrep community rules of E5, with their SHA-256 | — |
| `cwe79-eval/semgrep-xss/PROTOCOL-SEMGREP-XSS-DEVIATIONS.md` | Deviation D1 of E5: the hand confirmation could not hide the tool at case level | — |
| `cwe918-eval/compare-v06.json` | The four old families of `v0.6` against `v0.5` on eight sources | `multi-cwe-v0.6` |
| `cwe918-eval/ssrf-faults.json` | Nine scans with a CWE-918 run made to fail, plus the clean scan | `multi-cwe-v0.6` |
| `cwe918-eval/ssrf-timeout.json` | A CWE-918 Python run stopped at its 600-second limit | `multi-cwe-v0.6` |
| `cwe918-eval/compare-standalone.json` | CWE-918 alerts of the application against standalone CodeQL, per language run | `multi-cwe-v0.6` |
| `cwe918-eval/sarif-preserved-v06.json` | Merged SARIF results against stored alerts, eight scans | `multi-cwe-v0.6` |
| `cwe918-eval/timing.json` | Scan time of `v0.6` against `v0.5` on the same snapshots | `multi-cwe-v0.6` |

Labels (plan sections 21, 22, 24 and 25):

- E1: `expectedresults-0.1.csv` of BenchmarkPython, 16 `sqli` cases (5 vulnerable, 11 safe).
- E2: Juice Shop's `vuln-code-snippet vuln-line` comments tied to challenges in
  `data/static/challenges.yml` (2 SQL sites); no negative labels.
- E3: the labeled line ranges of SVEN's vulnerable and fixed functions, 174 pairs.
- E4: the vulnerable locations of the OSSF CVE Benchmark, matched by region. They are not
  independent of CodeQL: most explanations repeat a CodeQL query name.
- E5: regions taken from the fix diffs (lines the fix removes or changes on the pre-fix commit, plus
  three lines each side; lines it adds or changes on the fix commit). An AI assistant confirmed each
  detected location by hand, on packets that did not name the tool (deviation D1).

None of these measurements is to be rerun on the same labeled sources.
