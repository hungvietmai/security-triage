# Scan profile `command-injection-js-v0.1` (experimental)

CWE-78, JavaScript/TypeScript only: the JavaScript/TypeScript flow of the family `command-injection`,
separate from the Python member. Design and reasons: `docs/plans/pipeline-js.md`. Not measured on new
data; not a scan mode and not registered in the application.

It is the JavaScript/TypeScript configuration of `command-injection-v0.11` (tools and versions, the four
upstream and the four project Semgrep rules, ESLint `security/detect-child-process`, sink locator v2,
Semgrep's file selection, rule G4, the review scope for test folders, priority policy v0.2) with the two
changes below. It configures no Python: a composite scan gives Python its own member
(`family-composition-v0.3`).

## What changes

1. **One more source of flow evidence.** CodeQL runs the profile's own pack
   `rules/codeql/command-injection-mcp-js-v0.1` instead of the standard pack: byte copies of the two
   standard queries v0.11 runs (same SHA-256, so the same alerts) plus
   `st/cwe-78-js/mcp-command-injection`, whose source is the input of an MCP tool call
   (`setRequestHandler(CallToolRequestSchema, …)`, `McpServer.tool`, `McpServer.registerTool`) and whose
   sinks, reported place and sanitizers are those of `js/command-line-injection`. Its alert lies on the
   command argument of the call that runs it and maps to the located call like a standard alert.
2. **The evidence-backed review list** (`"review_list": "evidence-list-v1"`,
   `backend/app/triage/evidence_list.py`). After adjudication and after the review scope, every unit still
   under review is marked with the list it is on: `review` at priority P1 or P2, `reference` at U, P3 or
   P4. Nothing else changes: disposition, priority, alerts and adjudication record are those of v0.11's
   flow. A unit on the reference list is under review, stored, exported and counted; it is not filtered and
   not out of scope.

## Rule claims

`rule-claims-js-v1.json` holds the JavaScript entries of `rule-claims-v4.json` for Semgrep and ESLint,
unchanged, and three CodeQL entries:

- the two standard queries, with every claim field of v4 (`flow`; source `remote` and `library_input`) and
  the same `definition_sha256`; `query_pack` and `query_path` name the profile's pack, because that is
  where the bytes that run come from;
- `st/cwe-78-js/mcp-command-injection`: `claim_family` `flow`, `source_type` `mcp_tool_input`, not
  audit-oriented.

By the unchanged priority policy, an MCP alert with a valid trace to a located shell command makes its unit
P1 (strong flow and shell semantics); without a valid trace it is a flow claim with an important unknown,
P2. A unit that holds only a project Semgrep rule's alert stays P3, as in v0.11.

## What to expect

- The same units, alerts and filter decisions as v0.11 on code without MCP tool handlers; there the only
  difference is the `review_list` entry of each unit under review and the provenance values
  (`rule_claims_version`, `rule_claims_sha256`, `spec_sha256`, the CodeQL pack's name).
- On an MCP server: units of calls the tool input reaches gain a CodeQL flow claim and rise to the review
  list. The same source model found 2 of 8 cases on new data in the SSRF study; what it finds for CWE-78 on
  new data is not known.
- The review list is shorter than v0.11's review list and holds fewer cases: cases only a pattern rule
  finds are on the reference list. On the development data of 2026-11-26 the two top tiers held 12 of the
  18 cases v0.11 found on H3-JS.

## Limits

- The split uses the priority tiers as they are. A flow claim of Semgrep's `detect-child-process` on a
  call that starts a program without a shell is on the review list.
- No filter rule is added: for JavaScript/TypeScript only G4 filters.
- The MCP source model covers the MCP TypeScript SDK's `Server` and `McpServer` only.
