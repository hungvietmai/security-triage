# CodeQL queries

Upstream baseline queries come from the pinned CodeQL bundle (`tools/pins.env`) and are
selected by checksum-pinned configurations in `experiments/configs/`. Keep them distinct
from the custom evidence queries:

| Location | Content | Phase |
|---|---|---|
| [python-evidence/](python-evidence/README.md) | Bounded integer-guard diagnostic; produces review evidence and authorizes no suppression | CWE-78 (historical) |
| [path-traversal-v0.2/](path-traversal-v0.2/README.md) | Worker copy of the v0.2 CWE-22 baseline and evidence queries, used by the `path-traversal-v0.2` scan profile; byte-identical to the research pack | CWE-22 (product) |
| [command-injection-evidence-v0.2/](command-injection-evidence-v0.2/README.md) | Worker copy of the v0.2 safety-evidence library with the CWE-78 control and evidence queries; the adjudication step of the `command-injection-v0.2` scan profile runs them on the scan's own CodeQL database | CWE-78 (product) |
| [command-injection-evidence-js-v0.1/](command-injection-evidence-js-v0.1/README.md) | CWE-78 construction evidence for JavaScript/TypeScript: a control query for every `exec`/`execSync` call and an evidence query that proves a command line built only from constants and numbers; filter rule G5 of the experimental `command-injection-v0.4` profile. Tests: `tests/check.py` in the worker image | CWE-78 (experimental) Measured on the held-out set H2: filtered nothing, not integrated (`../../experiments/evaluation/cwe78-js-ghsa-v0.4/`). |
| [path-traversal-evidence-js-v0.1/](path-traversal-evidence-js-v0.1/README.md) | CWE-22 evidence for JavaScript/TypeScript: a control query for every `js/path-injection` sink with its enclosing call, and an evidence query that proves a path the server chooses (constants, process or operator directories, random names, and the location a proven multer configuration stores an upload at); filter rule G6 of `path-traversal-js-v0.3` in `multi-cwe-v0.9`. Tests: `tests/check.py` in the worker image | CWE-22 (experimental, the form's default profile) Measured once: 0 of 26 items filtered on the CWE-22 reserve, 84 of 153 (all Safe) on a supplementary set chosen for the mechanism (`../../experiments/evaluation/cwe22js-g6-v0.9/`). |
| [parser-differential-js-v0.1/](parser-differential-js-v0.1/README.md) | CWE-1471 detection for JavaScript/TypeScript: one result per gate (a validation or security step that decides on the request Content-Type value) with the body readers of the same package that name the same media type; the detection query of `parser-differential-js-v0.1` in `multi-cwe-v0.10`, cross-checked by rule G7 in the backend. Tests: `tests/check.py` in the worker image | CWE-1471 (pilot) Hono: the cross-check's witnesses differ before and after the fix of GHSA-4h7h-rv7c-7m2v (the same gate is kept on both); held-out Fastify: no decision recognised (`../../experiments/evaluation/cwe1471-js-v0.10/`). |
| [ssrf-mcp-js-v0.1/](ssrf-mcp-js-v0.1/README.md) | CWE-918 for JavaScript/TypeScript: a byte copy of the standard `js/request-forgery` and the project's `st/cwe-918-js/mcp-request-forgery` (the input of an MCP tool call, `setRequestHandler(CallToolRequestSchema, …)` or `McpServer.tool`/`registerTool`, reaching the URL of a request); member `ssrf-v0.2` of `multi-cwe-v0.11`. Tests: `tests/check.py` in the worker image | CWE-918 (experimental) Measured once on 8 held-out MCP repositories (with the Python pack): 2/8 detected, both also found by Semgrep alone; not integrated (`docs/plans/multi-cwe.md` §31). |
| [ssrf-mcp-py-v0.1/](ssrf-mcp-py-v0.1/README.md) | CWE-918 for Python: byte copies of `py/full-ssrf` and `py/partial-ssrf` and the project's `st/cwe-918-py/mcp-request-forgery` (a parameter of a FastMCP `tool` or low-level `call_tool` handler reaching the URL of a request); member `ssrf-v0.2` of `multi-cwe-v0.11`. Tests: `tests/check.py` in the worker image | CWE-918 (experimental) See the JavaScript pack. |
| `experiments/owasp-bp-pilot/ql/`, `ql_v02/` | Safety-evidence layer v0.1 (rejected) and v0.2 (current baseline) for CWE-22/78/79/643 | CWE-22 |
| `experiments/v03-interprocedural-guard/ql/` | v0.3 strict/scoped interprocedural guards for CWE-22 | CWE-22 (frozen) |
| `experiments/v021-normalization/pack/` | v0.2.1 development correction | CWE-22 (development) |
| `experiments/wave-c/ql/` | Extracted-file coverage check for Wave C | CWE-22 |

The CWE-22 packs are locked by the freeze manifests next to them; see
`experiments/README.md` and `docs/research.md`.
