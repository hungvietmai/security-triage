# Rule G6 for CWE-22 on JavaScript/TypeScript (`multi-cwe-v0.9`): development, lock and measurement

Evidence of the study in `docs/plans/multi-cwe.md` §29 and Chapter 3 §3.3.7. Copied from
`artifacts/cwe22js-eval/` by the orchestrating session; review packets, unpacked source trees, archives and CodeQL
databases are left out (they hold third-party code). The archives can be fetched again from
`codeload.github.com/<repo>/tar.gz/<commit>`; every case file records the commit and the SHA-256 the scans were
checked against.

| Path | What it is |
|---|---|
| `sources/{upload,extra,multer,topic}/` | The four supplementary sources: protocol (Vietnamese), deviations, scripts, freeze record, inventory and case lists. Each was frozen before its list was fetched |
| `ITEM-REVIEW.md` | The 25 Safe development items re-read against the flows CodeQL actually reports |
| `dev-scan-*.json`, `evidence-dev/`, `g6-dev-*.json` | Development scans (the two pinned queries, raw results), the evidence pack on each development database, and G6's decisions with the application's own code (`emulate_g6.py`) |
| `survey-topic-*.json` | multer configurations of the topic development cases as text (`checks.py survey`) |
| `labels-dev-new.json`, `DEV-RESULT.md` | Labels of the six newly filtered development units (made by the orchestrating session after it had seen the decision) and the development result |
| `rehearsal*` | The end-to-end rehearsal of the measurement on development data through the API |
| `PROTOCOL-G6.md`, `LOCK-G6.json`, `freeze_g6.py` | The measurement protocol and its lock (2026-11-18T11:03:19Z, worker image `sha256:c6c0e856…`), written before the reserve was built or read |
| `build_reserve.py`, `reserve/` | Cases of the sealed CWE-22 reserve split (set A) |
| `measure_g6.py`, `measure-reserve/`, `measure-supplement/` | One API scan per snapshot with `multi-cwe-v0.9`: scan read, report, SARIF export, every CWE-22 unit with its decision and evidence, and a manifest with statuses, pinned-bytes check and seconds |
| `make_packets_g6.py`, `answers/` | Blind review: the reviewer brief, the batches, the four answer files, the merged labels and empty templates for a human reviewer |
| `score_g6.py`, `checks.py`, `score-*.json` | Scoring: three stages, filtered units by label, independent checks (normalized configuration signatures) and repositories |
| `real-stack-mcphub.json`, `mixed-v0*.json`, `ui-v09/` | Real-stack checks: `mcphub` through the API, a mixed Python and JavaScript input (`pygoat`) with `v0.8` and `v0.9`, and the browser test outputs (`form-*` are the `v0.8` test, the rest `v0.9`); `ui-v09-default/` is the rerun after `multi-cwe-v0.9` became the form's default (the `v0.9` scan made with the form's default, the `v0.8` scan picked in the form) |

Reproduce a score (archives needed for the signatures):

```bash
python -X utf8 -I experiments/evaluation/cwe22js-g6-v0.9/score_g6.py \
  experiments/evaluation/cwe22js-g6-v0.9/measure-supplement \
  experiments/evaluation/cwe22js-g6-v0.9/sources/topic/cases-held_out-t1.json <archive dir> \
  experiments/evaluation/cwe22js-g6-v0.9/answers/answers-merged.json /tmp/score.json
```

`LOCK-G6.json` hashes the bytes of the Windows working tree at lock time. The profiles and the pack are kept
byte-for-byte (`-text` in `.gitattributes`). Six backend files (`path_evidence.py`, `families.py`, `detection.py`,
`profile.py`, `task.py`, `Dockerfile.worker`) had CRLF there and Git stores them with LF: convert LF to CRLF before
hashing them (every line ended in CRLF, so the round trip reproduces the locked hashes).

The scripts were written for the paths under `artifacts/cwe22js-eval/`; run them from there, or pass the bundle's
paths as above. Never rescan set A or set B: both are measured.
