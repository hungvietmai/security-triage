# CWE-918 on GitHub advisories: profile `multi-cwe-v0.6`, member `ssrf-v0.1`

Independent evaluation of the CWE-918 family of `multi-cwe-v0.6` on 64 GitHub Security Advisories
(24 pip/Python, 40 npm/JavaScript-TypeScript), measured once on 2026-11-17. The write-up is
[docs/plans/multi-cwe.md section 27](../../../docs/plans/multi-cwe.md#27-đánh-giá-độc-lập-cwe-918-trên-advisory-ghsa-pip-và-npm-multi-cwe-v06-2026-11-17).

This folder keeps, byte for byte, the files of the measurement that hold no third-party code. The
originals were frozen in `artifacts/cwe918-eval/ghsa/` (not tracked by Git); the snapshot archives,
the fetched repositories, the CodeQL runs (SARIF, logs), the fix diffs and the labeling packets stay
there because they contain the code of the 64 projects.

## What was measured and how

- **Question:** how many pre-patch cases the three pinned CodeQL queries of `ssrf-v0.1`
  (`py/full-ssrf`, `py/partial-ssrf`, `js/request-forgery`) detect, how many patched locations they
  still report, and how many review items they produce.
- **How it ran:** through the application's own `run_codeql` adapter in the worker image
  `security-triage-worker:v06-measure` (`sha256:272b8a94…`), only those three queries. This is not a
  full five-family scan: the five-family acceptance of `multi-cwe-v0.6` is section 26 of the plan.
- **Order:**
  1. inventory (`inventory.py`, advisory pages fetched 2026-11-17T11:25:54Z);
  2. case build (`build_cases.py 40`);
  3. labels set before any CodeQL run (`LABELING.md`, `labels/`, `labels.json`);
  4. protocol frozen 2026-11-17T12:21:51Z (`PROTOCOL-GHSA-SSRF.md`, hashes in `PROTOCOL-GHSA-SSRF.sha256`);
  5. amendment 1 frozen 12:37:25Z, before any result was read (`PROTOCOL-GHSA-SSRF-AMENDMENT-1.md`);
  6. one run per snapshot (`run_measure.sh`, `ghsa_runner.py`, 12:21:57Z–13:14:46Z, no rerun);
  7. scoring with the frozen `score.py`;
  8. supplementary figures with `report.py`, because the frozen summary misses parts of section 7
     (deviation D1, `PROTOCOL-GHSA-SSRF-DEVIATIONS.md`);
  9. post-hoc review (`posthoc_review.py`, `posthoc-review.json`, `dataflow-review.json`).
- **Who labeled:** AI assistants (four subagents and the main assistant, a second labeler on 12
  cases, Codex for the independent URL-source labels). No human labeler.

## Rebuild the final tables

From the repository root, with nothing but this folder:

```bash
python -X utf8 -I experiments/evaluation/cwe918-ghsa-v0.6/rebuild_tables.py
```

It reads `score.json`, `source/sources.json`, `posthoc-review.json` and `dataflow-review.json`, and
writes `tables.json` and `tables.md` (the copies kept here are the output of that command). Expected headline values:

| | Python | JavaScript/TypeScript |
|---|---|---|
| Eligible cases (labeled `request_sink`) | 20 | 23 |
| Complete pairs / partial pairs | 20 / 0 | 21 / 2 |
| Detected / missed (complete pairs) | **1 / 19** | **2 / 19** |
| Patched location still reported (detected locations) | 1/1 | 2/2 |
| CWE-918 review units before the fix (at labels / unclassified), commits | 5 (1 / 4), 24 | 33 (2 / 31), 39 |
| Median seconds per run, database / analysis (language of the run) | 10.3 / 13.1 | 11.0 / 14.4 |

Both languages: **3/41 complete pairs detected**; 22 of the 40 undetected cases have a verified
cause. `experiments/tests/test_cwe918_ghsa_bundle.py` checks every copied file against the frozen
hash lists and rebuilds the tables in a temporary copy of this folder.

## Rerun the measurement (not needed to rebuild the tables)

The scripts are the frozen ones; their paths assume `artifacts/cwe918-eval/ghsa/`. Running them
again needs the 128 snapshot archives (`build_cases.py` refetches them from GitHub; `cases.json` pins
their SHA-256) and the worker image above. The 128 snapshots have now been analyzed once with this
configuration, so a rerun is no longer an independent measurement of it.

## Licence of the advisory data

`advisories/page-*.json` are pages of the GitHub Advisory Database API, published under CC BY 4.0
by GitHub; `candidates.json`, `cases.json` and `source/digest.md` quote them.
