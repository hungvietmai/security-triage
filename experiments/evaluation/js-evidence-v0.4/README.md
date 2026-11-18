# Development of rule G5: CodeQL construction evidence for JavaScript/TypeScript (CWE-78)

Development data only. The evidence pack
[rules/codeql/command-injection-evidence-js-v0.1/](../../../rules/codeql/command-injection-evidence-js-v0.1/README.md)
and rule G5 of the experimental profile `command-injection-v0.4` were written while looking at the
84 npm sources of [../js-matching-v0.3/](../js-matching-v0.3/README.md) and their labels in
[../js-labels-v0.3/](../js-labels-v0.3/README.md). Nothing here is an independent measurement.

## Files

| File | Purpose |
|---|---|
| `fetch_archives.py` | Fetches from the npm registry the archives of the 84 sources that the label cache lacks; keeps an archive only when its SHA-256 equals the snapshot the saved v0.3 export scanned |
| `dev_run.py` | Runs inside the worker image: for each source, the worker's own unpack, Semgrep target selection, sink locator and CodeQL database, then the pack's control and evidence queries and its guard diagnostics. Records the located `exec`/`execSync` calls, the calls each query reports and every guard trip |
| `dev_score.py` | Joins a dev run with the saved v0.3 exports and the 146 labeled units: proofs by label, what G5 would filter (decided from each alert's rule claim, read from the saved SARIF and `rule-claims-v3.json`, as the rule decides it), proofs kept on a flow claim or an unresolved claim, the known vulnerable sites, and the proofs that carry no alert |
| `regression.py` | Through the running application, on six of these sources: `command-injection-v0.3` after the code change gives the saved v0.3 export, `v0.4` differs from it only by G5, and each SARIF keeps every original alert |

Outputs go to `artifacts/js-evidence-v0.4/` (not tracked by Git).

```bash
python experiments/evaluation/js-evidence-v0.4/fetch_archives.py artifacts/js-evidence-v0.4/archives
docker run --rm -v "$PWD:/repo:ro" -v "$PWD/artifacts/js-labels-v0.3/cache:/cache:ro" \
  -v "$PWD/artifacts/js-evidence-v0.4/archives:/cache2:ro" -v "$PWD/artifacts/js-evidence-v0.4/dev:/out" \
  --entrypoint python security-triage-worker:latest /repo/experiments/evaluation/js-evidence-v0.4/dev_run.py
python experiments/evaluation/js-evidence-v0.4/dev_score.py artifacts/js-evidence-v0.4/dev/dev-run.json
python experiments/evaluation/js-evidence-v0.4/regression.py collect artifacts/js-evidence-v0.4/regression
python experiments/evaluation/js-evidence-v0.4/regression.py compare artifacts/js-evidence-v0.4/regression
```

## Result with the final pack (2026-11-18)

- **Calls:** the locator finds 326 `exec`/`execSync` calls; the control query examines the exact span
  of 323. The other three are in `.js` files named like a `.ts` file of the same folder, which
  CodeQL skips as compiled output; G5 keeps them.
- **Proofs:** 161 calls, 159 of them on lines no tool reported (mostly constant commands in test
  code).
- **Labeled units (146):** proven 2 safe, 0 vulnerable, 0 undetermined. G5 would filter one,
  `nodemon` `lib/version.js:79` (only ESLint's pattern rule reported it). The other,
  `killport` `index.js:29`, stays: Semgrep's `detect-child-process` is a taint rule and claims a
  flow from the callback parameter `pid`. Safe units left in the review list: 10 to 9; review items
  145 to 144.
- **Known vulnerable sites (69):** one is proven, `enpeem` `index.js:71`. It is the SecBench.js
  published sink, which points at `exec('npm -v')`, a constant command; the injectable call of that
  function is line 114 (labeled vulnerable), which the control query examines and the evidence
  query does not prove.
- **Regression:** 6/6 sources pass all three checks, run twice through the application: before the
  held-out measurement, and on 2026-11-18 after the JavaScript sink-locator fix (rebuilt worker;
  `nodemon` carries the one G5 decision, the other five none).
- **Guard:** gave up for a whole database in 3 of 84 sources (a direct eval of a computed string, a
  computed write on `global`, `new Function`).
- **Adversarial review:** two rounds by another model, 21 and 8 cases built to get an injectable
  command proven. The pack before the fixes proved 20 of 21 and 7 of 8; the final pack proves none.
  They are the pack's `adversarial*` test suites.

The ceiling on this data was known before writing the pack: of the 10 safe units left after v0.3,
only two have a command made of constants and numbers; the rest need evidence of validation or
escaping, which the pack does not model.

Held-out result: on 40 npm advisories never used before (`../cwe78-js-ghsa-v0.4/`), G5 filtered
nothing: the 49 `exec`/`execSync` candidates of the completed scans were all examined and none was
proven. G5 is not integrated.
