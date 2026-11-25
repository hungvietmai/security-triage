# Scan profile `path-traversal-v0.4` (experimental)

CWE-22, Python, CodeQL only. Detection is that of `path-traversal-v0.2`, byte for byte: the same Python
configuration file (`profiles/path-traversal-v0.2/python.json`), the same evidence pack
(`rules/codeql/path-traversal-v0.2`), the baseline query `st/cwe-22/none` and the evidence query
`st/cwe-22/all`, on one CodeQL database. The name skips `v0.3`, which already names an unintegrated research
pack.

## What changes: a reason ledger (`"adjudication": {"reasons": "per-reason-v1"}`)

`path-traversal-v0.2` decides per reported location: a location the evidence query no longer reports drops to
P4 and leaves the review list; any other stays at P1. This profile keeps that decision and records why, per
baseline alert and per flow (`app/triage/safety_ledger.py`, decisions `safety-evidence-ledger-v1`).

- **Flows.** Both queries are `@kind problem` and select one row per (source, sink) pair. CodeQL folds the rows
  of one sink into one result whose `relatedLocations` are its sources. A flow is one (sink, source) pair, and
  its source is keyed by URI and full region.
- **Refuted flow:** the evidence query no longer reports it, either nothing at the location or the location
  without that source. **Open flow:** the evidence query still reports it, and the ledger names the evidence
  result.
- **Filtered location:** only when every flow of every baseline alert there is refuted. On a complete run whose
  locations have a region, this happens exactly when the evidence query reports nothing there. The decision
  then equals `v0.2`'s.
- **Kept location, with the reason:**
  - the run is incomplete: priority U, every reason `not_checked` (`run_incomplete`). `v0.2` holds such alerts
    as units without a ledger;
  - the location has no region to compare, an alert names no source, or the evidence query names a source the
    baseline does not: priority P1, `not_checked` (`evidence_baseline_does_not_report_this_alert`);
  - the location is still reported but its flows cannot be told apart: `open`
    (`evidence_query_still_reports_flow`).

## Traceability

- **Unit read:** `GET /scans/{id}/units/{unit_id}` returns the ledger (`adjudication.reasons`, with `flows` per
  baseline alert and the evidence result that still reports a flow).
- **Unit sheet:** the table "Lý do báo và trạng thái" shows one row per baseline alert, with its flows.
- **SARIF:** in `GET /scans/{id}/report.sarif`, each baseline result carries `properties.securityTriage.reason`.
