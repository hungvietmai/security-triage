# CWE-1471 pilot on JavaScript/TypeScript (`multi-cwe-v0.10`): Hono, held-out Fastify and Qwik, follow-up Hono fix

Evidence of the pilot in `docs/plans/multi-cwe.md` §30 and Chapter 3 §3.3.8. Copied from `artifacts/cwe1471-eval/`
by the orchestrating session. Left out because they hold third-party code: the archives, the unpacked sources, the
CodeQL databases, the fix diffs, upstream source files and the Semgrep rule files (their SHA-256 are in
`tools/rules-js.json`; the tree is `semgrep/semgrep-rules@a84ff9cc`). The `patch` fields of GitHub commit records are
removed. The archives can be fetched again from `codeload.github.com/<repo>/tar.gz/<commit>`; `FREEZE-PROTOCOL.json`,
`fastify-247c/SELECTION.md` and `DEVIATIONS.md` record their SHA-256.

| Path | What it is |
|---|---|
| `PROTOCOL-CWE1471.md`, `FREEZE-PROTOCOL.json` | The protocol (Vietnamese), hashed before any scan (2026-11-18T15:18:49Z) with the two Hono archives |
| `DESIGN-QP.md`, `LOCK-CWE1471.json` | The definitions of configurations Q (the project's query alone) and P (`multi-cwe-v0.10`, query plus cross-check), and the lock (16:10:44Z, 59 files, worker image `sha256:b4ffe1d850bc…`) written before the held-out case was unpacked |
| `DEVIATIONS.md` | D1: the follow-up Hono advisory GHSA-92p4-j3wq-jmqx found after the lock; D2: the behaviour-based scoring of the extra case, written before it ran; D3: the reading of the main table's post-patch snapshot with GHSA-92p4's classes, written after seeing the results |
| `hono-4h7h/` | Development case GHSA-4h7h-rv7c-7m2v (`34f90432`, `d88fab37`): `baseline/<snap>/` (C: CodeQL SARIF of two suites, extraction file list, logs; S: Semgrep JSON), `packout/` (Q: SARIF of the pack, the cross-check on it), `v09/` (V) and `v010/` (P) with scan, units, report, SARIF export and tool runs |
| `fastify-247c/` | Held-out case GHSA-247c-9743-5963 (`b06a196b`, `3ce3ae67`): the selection record, advisory texts, commit metadata, and every configuration run once after the lock |
| `qwik-r666/` | Second held-out case GHSA-r666-8gjf-4v5f (`5f65bae2`, `eebf610e`), chosen after the lock by the same criteria from a systematic search (`search/`, 652 npm advisories; `SELECTION.md` hashed before its sources were fetched, DEVIATIONS.md D5), every configuration run once |
| `sample/` | The real-code sample (DEVIATIONS.md D7): 14 fixed HTTP frameworks and body middlewares at their default-branch head (`pins.tsv`: commit, archive SHA-256, size), the query's SARIF on each and the log |
| `ablation/` | The ablation in the real pipeline (DEVIATIONS.md D6): the specification, both composite manifests (with and without the `crosscheck` block), the driver run in the locked worker image, its log, the per-snapshot outputs and `result.json` |
| `hono-92p4/` | Extra case from the same repository, GHSA-92p4-j3wq-jmqx (`61f7c59e`, `b0af6bb`), run once with the locked configuration |
| `score-*.json` | `score-hono.json` and `score-fastify.json` from the locked `tools/score_cwe1471.py`; `score-addendum-*.json` from `tools/score_addendum.py` (D2 and D3) |
| `related-alerts.md`, `related-alerts.json` | Every CodeQL and Semgrep alert in the files that take part in each case's mechanism, with CWE tags and the mechanism it reports (`tools/related_alerts.py`) |
| `table-cwe1471.md`, `table-cwe1471.json` | Every configuration on the six snapshots (items, hits, false positives, witnesses, status, seconds), read from the score files by `tools/table_cwe1471.py` |
| `tools/` | The scripts: C and S in the worker image (`run_baseline.sh`), Q (`run_pack.sh`), V and P through the API (`run_v09.py`), the cross-check of a SARIF file, the scoring, the lock |
| `*.log` | Run logs and the regression runs (G6 pack suites, full-stack form tests, backend on PostgreSQL) |

Rebuild a table (from the repository root, with the backend importable):

```bash
PYTHONPATH=backend python -X utf8 experiments/evaluation/cwe1471-js-v0.10/tools/crosscheck_sarif.py \
  experiments/evaluation/cwe1471-js-v0.10/hono-4h7h/packout/pack-pre.sarif
```

The scoring scripts read the folders under `artifacts/cwe1471-eval/`; run them there, or point `BASE` at a copy of this
bundle laid out as the artifacts folder (`hono-4h7h` at the top, `fastify-247c` as `heldout`, `hono-92p4` as `extra`).
The held-out case is measured; do not rescan it with a later version of the query or the cross-check.

Notes on the records:

- `LOCK-CWE1471.json` hashes the bytes of the Windows working tree at lock time. The pack and the two profiles are kept
  byte-for-byte (`-text` in `.gitattributes`). Backend files with CRLF there are stored by Git with LF: convert LF to CRLF
  before hashing them.
- `artifacts/cwe22js-eval/rule/freeze_g6.py check` now reports five backend files as changed. That is by design: rule G7
  changed code shared with G6 after the G6 measurement; the measured bytes of G6 are in commits `3d4a46f` and `89f905c`.
- In `score-addendum-d88-as-92p4.json` the key `P_false_positive_post` names the second snapshot of that reading,
  `d88fab37`, which GHSA-92p4 says is still vulnerable: `true` there is a hit, not a false positive (DEVIATIONS.md, D3).
