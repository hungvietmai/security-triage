# command-injection-v0.6

`command-injection-v0.5` with one change, for Python only: how a partial run is adjudicated.

- **v0.5 and every older profile:** a partial Python run (a detection scanner or the sink locator did not analyse every
  file) filters nothing; every candidate stays in the main review list ("chạy dở thì giữ").
- **v0.6 (`adjudication.partial_runs: per-candidate-v1`):** on such a run the adjudicator gets the files that each
  partial step says it did not analyse, read from that step's SARIF tool execution notifications (Bandit through
  `json-to-sarif-v1`, CodeQL's syntax-error diagnostics) and from the sink locator's own list. Then, per candidate:
  - a candidate in one of those files is kept (`candidate_file_not_analysed_by_every_tool`);
  - otherwise only the local rule G2 may act: the whole command is a string literal, by the locator's proof and by
    Bandit's LOW rating, with no flow claim. Its evidence lies in the candidate's own call, so a file elsewhere that
    a tool skipped cannot change it. The filtered candidate's evidence records the skipped files;
  - the flow rules G1 (CodeQL safety evidence) and G3 (Semgrep dead branch) do not act, since a skipped file could
    hold part of a flow;
  - a failed step, or a partial step whose log names no file (Semgrep does not report skipped files), keeps every
    candidate, as in v0.5.
- **Unchanged:** everything else, including every decision of a complete run; the JavaScript config is v0.3's file.
- **Measurement:** `docs/plans/multi-cwe.md` section 35; evidence in `artifacts/cwe78-py-eval/step5/`.
