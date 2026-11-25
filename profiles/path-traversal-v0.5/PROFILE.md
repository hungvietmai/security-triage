# Scan profile `path-traversal-v0.5` (experimental)

CWE-22, Python, CodeQL only. Detection is that of `path-traversal-v0.2` and `path-traversal-v0.4`, byte for byte:
the same Python configuration file (`profiles/path-traversal-v0.2/python.json`), the same evidence pack
(`rules/codeql/path-traversal-v0.2`), the baseline query `st/cwe-22/none` and the evidence query `st/cwe-22/all`,
on one CodeQL database. `path-traversal-v0.4` stays as it is: its eight measured scans record its manifest hash.

## What changes from v0.4: ledger v2 (`"adjudication": {"reasons": "per-reason-v2"}`)

`app/triage/safety_ledger_v2.py` (decisions `safety-evidence-ledger-v2`) runs ledger v1 of v0.4, then keeps every
location where a flow cannot be named. A flow is one (sink, source) pair: CodeQL folds the sources of one sink into
one result's `relatedLocations`, and a source is keyed by URI and full region.

- **Refuted flow:** the flow is named and the evidence query no longer reports it.
- **Filtered location:** every flow of every baseline alert there is refuted.
- **Kept location, with the reason:**
  - a baseline alert names no source. It is kept whether the evidence query reports the location or not; v0.4
    filtered it when the evidence query was silent. Every entry is `not_checked`, code
    `baseline_alert_names_no_source`, decision `EV_KEPT_SOURCES_UNKNOWN`, P1;
  - an evidence result at the location names no source: which flows it still reports cannot be told. Code
    `evidence_result_names_no_source`, same decision;
  - the run is incomplete: priority U, `not_checked`, `run_incomplete` (as v0.4);
  - the location has no region, or the evidence query names a source the baseline does not: P1, `not_checked`,
    `evidence_baseline_does_not_report_this_alert`, decision `EV_KEPT_NOT_COMPARED` (as v0.4);
  - a flow is still reported: `open`, `evidence_query_still_reports_flow` (as v0.4).
- The location-level code of a location kept for missing sources is `no_refuting_evidence`, so its evidence state
  is "not enough evidence"; the entries name which side lacked sources.

## Traceability

Each ledger entry keeps the alert's `raw_id` (its result in the SARIF CodeQL wrote). `GET /scans/{id}/units/{unit_id}`
returns the ledger and gives each raw alert its run and result index in `/report.sarif`; the unit sheet opens that
result, and the exported result carries `properties.securityTriage.reason`.

## Limits

A flow is a CodeQL source node: every flow from a Flask `request` shares the line that imports it, so two handlers
that both read `request` are one flow. The ledger then keeps or filters them together.
