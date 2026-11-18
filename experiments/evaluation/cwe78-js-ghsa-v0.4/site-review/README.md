# Site-label review: the 10 cases labeled twice and all 40 cases

A separate analysis, added after the protocol was frozen (deviation D5 in
`../PROTOCOL-CWE78-JS-DEVIATIONS.md`). The protocol's result on 40 cases is `../score.py` with labeler
`1`'s site labels and does not change.

| File | What it is |
|---|---|
| `site_review.py sheet` | Writes `REVIEW.md` (the 6 cases whose two site records differ: advisory, fix diff, each labeler's sites with code at the pre-patch commit, and the hit criterion) and an empty `answers.json` |
| `REVIEW.md` | The sheet for the reviewer. No scan output is in it |
| `adjudication-orchestrator.json` | The orchestrating assistant's adjudication of the 6 cases, written before any scan result was read; the user accepted it as the reviewer's verdict (2026-11-18) |
| `answers.json` | Left empty for another reviewer; scored only when every decision is filled |
| `site_review.py score` | After the scans: on the 10 cases, known sites a candidate starts on and those it does not, for labeler 1, labeler 2 and each filled adjudication; writes `score-10-cases.json` |
| `site_review.py sheet40` | Writes `REVIEW-40.md` (every one of the 40 cases, the six disputed ones first; advisory, fix diff, each proposed site with its code; no scan output, priority or decision) and an empty `answers-40.json`. The sheet quotes third-party code and stays out of Git |
| `answers-40.json` | The independent review of the 40 cases, supplied by the user on 2026-11-18 (who filled it is not recorded here): 24 cases with `shell_command` sites, 5 `argument_injection`, 8 `other`, 3 `chưa xác định` |
| `score_40.py` | On the 40 cases, sites reported and missed for labeler 1 (the protocol) and the reviewer, on the 10 cases also for labeler 2 and the assistant's adjudication, and the reviewer's decision against labeler 1's case by case; writes `score-40-cases.json` |

Counting follows `score.py`: only `shell_command` cases labeled `labeled`, only pre-patch snapshots whose
scan completed on the pinned bytes, and a site is reported when a candidate in the same file starts on
its `pre_line`.

Result (`score_40.py`): labeler 1, 22 cases, 31 sites reported, 13 missed (the protocol's 44 known sites);
the reviewer, 20 cases, 27 reported, 10 missed. G5 filtered nothing, so every reported site stays after v0.4
for both. The reviewer and labeler 1 agree on 31 of 40 cases (decision and sites), differ only in sites on 3
and in kind or resolution on 6.
