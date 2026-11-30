# command-injection-js-gate-v0.1

Four synthetic-only Opengrep 2.1.0 taint rules for the CWE-78 corroboration gate.
This pack is a **gate candidate**, not part of any profile. No real target source was used
when writing it. A match asserts a modeled source-to-shell flow; the controller still has
to validate the synthetic expectations and measure the gate.

| Rule file | Rule ID | Source |
| --- | --- | --- |
| `exported-param.yaml` | `st-og-js-exported-param-cmd` | Parameters of CommonJS exported functions, arrows and class methods (direct or referenced exports), plus direct ES `export function`, `export async function`, `export const` and `export class` declarations |
| `argv.yaml` | `st-og-js-argv-cmd` | `process.argv`, including an indexed element and values derived from it |
| `http.yaml` | `st-og-js-http-cmd` | Express/Fastify request `query`, `body`, `params`, `headers`; Koa `ctx.request` fields and context aliases; inline or locally declared registered handlers, plus Fastify object routes |
| `mcp.yaml` | `st-og-js-mcp-cmd` | `request.params.arguments`, destructured argument bindings and local params aliases in a `CallToolRequestSchema` handler, and the first argument of `tool`/`registerTool` handlers, including destructured parameters and local callback references |

Each file repeats the same 20 sink specifications and six sanitizer specifications.
Repeated blocks are written out in full, without YAML anchors or aliases, for compatibility
with Opengrep 2.1.0. The only interprocedural switches are together
under `options` in each rule: `taint_intrafile: true` and `interfile: true`.
`--enable-interfile` is required for the cross-file scan. The requested option spellings
are retained for the controller's pinned 2.1.0 runtime check.

## Sinks and sanitizers

- `child_process` and `node:child_process`: `exec`/`execSync` command argument;
  `spawn`/`spawnSync`/`execFile`/`execFileSync` command and argument-array positions
  when inline options or a bound options object enable a shell.
- Bindings include CommonJS namespace/member/destructured/renamed forms, ES namespace,
  default/named/renamed imports, and inline `require` calls.
- A local function produced by `util.promisify(exec)` is a command sink. Both the
  `util` factory and `child_process.exec` binding are checked, including named aliases.
- `shelljs.exec`, including namespace, direct require, and named/renamed bindings.
- `shell-quote.quote(...)` and `shell-escape(...)` sanitize their returned values only.
  `JSON.stringify(...)` is deliberately not a sanitizer. Sanitizing one occurrence must
  leave the original variable tainted.

Known falsy shell literals (`false`, `null`, `undefined`, `NaN`, `0`, `0.0`, `0n`, empty
strings/templates) are excluded. Other shell expressions are conservatively considered
potentially enabled. Options assembled by mutation, arbitrary spreads, or distant
factories are outside the syntactic shell-option model. Options/callback fields are
never sink arguments by themselves.

## Controller commands

Run **inside the controller's existing Opengrep 2.1.0 Linux worker**, offline with
`--network none`, with the repository mounted at `/repo`. Do not execute any fixture.
The implementer cannot start this worker or run Opengrep on this Windows checkout.

From `/repo`, use the synthetic whole-project scan command, then compare its JSON
findings with all fixture annotations:

```sh
PACK=rules/opengrep/command-injection-js-gate-v0.1
opengrep scan --strict --enable-interfile --no-rewrite-rule-ids \
  --config "$PACK" --json "$PACK/tests"
```

The controller must compare the scan's `(path, line, rule ID)` results with the
`ruleid:`/`ok:` annotations, including `tests/interfile/`. There must be no missing
positive, no finding at an `ok:` line, and no unannotated finding. Lines annotated
`todoruleid:` document known gaps and are excluded from both sides of that comparison;
they are neither required positives nor forbidden findings. The current fixtures contain
131 required positive expectations, 62 negative expectations and two `todoruleid:` gaps.

The controller's `opengrep test --strict --enable-interfile --config "$PACK"
"$PACK/tests/unit"` invocation reported **No unit tests found**. The built-in runner pairs
rule and fixture base names; this layout also includes shared fixtures (`helpers.js`,
`sink-boundaries.js`) and interfile pairs (`source.js`, `sink.js`) without corresponding
rule base names. Use the whole-project scan and annotation comparison above as the
acceptance check for this layout. An empty built-in test run is not a passing check,
and per-file annotation tests alone cannot establish the two-file flows. In each cross-file
callee, the exported-parameter rule intentionally also reports its own independent
source class, alongside `argv` (require pair) or `http` (import pair).

After synthetic acceptance, the controller freezes final bytes before any real scan:

```sh
PACK=rules/opengrep/command-injection-js-gate-v0.1
sha256sum "$PACK/argv.yaml" "$PACK/exported-param.yaml" \
  "$PACK/http.yaml" "$PACK/mcp.yaml" > gate/RULES.sha256
```

`gate/` and its manifest are controller-owned; this dispatch only authorizes creation
under the pack plus the task report. No freeze is asserted before controller acceptance.
After freezing, the controller scans each separately authorized snapshot root with:

```sh
PACK=rules/opengrep/command-injection-js-gate-v0.1
opengrep scan --strict --enable-interfile --no-rewrite-rule-ids \
  --config "$PACK" --json "$SNAPSHOT"
```

`SNAPSHOT` is supplied by the controller. Never use the repository root as a scan target.
The rule writer does not inspect or scan any real snapshot.

## Synthetic fixtures

| Fixture under `tests/` | What its annotations pin |
| --- | --- |
| `unit/argv.js` | `process.argv`; CommonJS/inline/node-prefixed sinks; all shell process families; three promisify forms; shelljs; constant, sanitizer and no-shell negatives; same-file returned helper; JSON serialization stays tainted |
| `unit/argv.ts` | Typed argv; namespace/default/named/renamed imports; aliased promisify; shelljs alias; named/namespace/default sanitizer bindings |
| `unit/exported-param.js` | CommonJS function/object/reference/arrow/member exports and exported class method; constant, quoted, no-shell, private-function negatives |
| `unit/exported-param.ts` | Typed named/arrow/function-expression/async-function-expression exports; matching private function-expression negatives; instance/static class methods; JSON serialization and escaping; default function and separately exported class are `todoruleid:` gaps |
| `unit/private-no-exports.js` | No exports: private named/anonymous/async functions, block/expression/async arrows, instance/static/async class methods and an arrow callback must not become exported-parameter sources |
| `unit/http.js` | Express four field classes, Koa request/context fields in middleware and router methods, arbitrary callback names, registered local handler, same-file returned helper; constants, quoting, no-shell and unregistered request-shaped object negatives |
| `unit/http.ts` | Typed Fastify fields and object-route handler; Koa router post/get fields and named handler; quote sanitizer |
| `unit/mcp.js` | Low-level CallTool input, all four argument-binding forms in inline and named handlers, tool overloads, registerTool, destructuring, named callbacks, helper return; name-only constant maps and all bindings under a different schema remain negative; constants, quoting, no-shell, different schema and callback-extra negatives |
| `unit/mcp.ts` | Aliased CallTool schema import with all four low-level argument-binding forms and a name-only constant-map negative, typed/destructured tool input, escaping |
| `unit/helpers.js` | Four private helpers with actual sinks reached from each source class; requires intrafile call analysis |
| `unit/sink-boundaries.js` | Renamed process members, each command/array position, inline require, shell options variables; options-only taint and shell-disabled negatives |
| `interfile/require/source.js`, `sink.js` | `process.argv` crosses a CommonJS require boundary to the callee's exec sink; also pins exported-parameter detection |
| `interfile/import/source.ts`, `sink.ts` | HTTP input crosses an ES import boundary to the typed callee's exec sink; also pins exported-parameter detection |

Fix round 3 adds, for every source class, `exec` with a tainted template literal,
`execSync` with concatenation, shell-enabled `spawn` with a tainted template, and a
local command assembled in two statements. Each class also has a template containing
only constants that must stay negative. These cases extend `argv.js`,
`exported-param.ts`, `http.js` and `mcp.js`.

All files are synthetic and intended only for parsing/scanning. Some undefined framework
objects are deliberate; dependencies are not needed and the fixtures must not run.

## Validation status and limits

Local checks cover YAML loading/duplicate keys, pack invariants, annotation IDs, LF/no
BOM/whitespace, and Node syntax checking of the JS/TS fixtures. In fix round 1,
expanding every anchor and alias preserved the parsed YAML content of all four rules;
plain-text and YAML-token checks confirmed no anchors or aliases remain. The controller's
initial Opengrep 2.1.0 run rejected the aliases before loading any rules. After fix round 1,
the controller loaded all four rules and found all 89 then-required positives, but also
reported the exported-parameter rule at one `ok:` line and 37 unannotated lines. Fix round 2
removed the source alternatives identified by the controller's bisection. The controller's
last offline run passed all 87 required positives, with zero findings at `ok:` lines and
zero unannotated findings. Fix round 3 adds low-level MCP argument bindings, Koa router
sources, direct ESM function-expression exports and command-construction regressions.
Acceptance of the expanded 131-positive/62-negative fixture set, runtime and gate
acceptance remain **pending controller output**. No rule hashes have been frozen yet.

Default ES exports and export lists are a known exported-parameter coverage gap.
The controller's Opengrep 2.1.0 run showed that `export default ... function` patterns
matched private functions and arrow callbacks even in files with no exports, apparently
because the pattern parser drops `export default`. ES `pattern-inside` alternatives
for `export { f }`, `export { f as name }` and `export default f` also failed to require
an actual export; these were removed from function and all class-reference blocks.
All default-export declaration patterns, including classes, are omitted conservatively
until an export anchor is proven by the pinned engine. Direct ES named declarations and
CommonJS export forms remain modeled. The two existing default-function/export-list
positives now use `// todoruleid: st-og-js-exported-param-cmd`; the no-export fixture
protects private functions, class methods and callbacks against the reported false positives.

Framework handlers are recognized by their registration syntax, not a full proof of the
receiver's framework type. Likewise, `tool`/`registerTool` are API-shape patterns. Dynamic
exports, re-export chains, computed property names, distant callback definitions, and
runtime-built options can require additional modeling. Formal-parameter matching of TS
destructuring and exported class methods specifically needs the pinned engine check.

Syntax references used only for authoring:
[taint scope](https://www.opengrep.dev/docs/rule-syntax/taint-mode.html),
[interfile option alias](https://www.opengrep.dev/docs/rule-options/taint_interfile.html),
[parameter sources](https://www.opengrep.dev/docs/rule-syntax/pattern-sources.html), and
[test commands/target pairing](https://www.opengrep.dev/docs/commands/test.html).
These current docs do not substitute for a check against the controller's pinned binary.
