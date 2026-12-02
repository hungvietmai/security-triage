# Cell configurations — specification, schema 1

Every cell manifest of this folder pins this file. It describes the schema only; the list of cells and their status is
in `backend/AGENTS.md`. A change of this specification is a new file and a new schema number, never an edit.

A cell is one analysis family on one language. Its manifest (`profiles/cells/<cell-id>/cell.json`, `"kind": "cell"`) is an
opt-in layer beside the member profiles: no existing profile, composite or default refers to it, and the scan task does not
load it. Loader: `backend/app/scanners/cells.py`. Entry point: `backend/app/workflows/scans/cell_core.py`.

## What a cell declares

- `member`: one existing member profile, pinned by the SHA-256 of its manifest. The member's own loader verifies everything
  the member pins. The cell uses the member's config of one `language`.
- `components.detection_sources`: each with `id`, `tool`, `level` (`B1` the tool as configured inside the pipeline, `B2` the
  tool with its official fitting security rule set, `B3` the extended audit set), `rule_set`, `rules`, `pins`, `enabled`.
  Several sources of one tool must split its rules without overlap.
- `components.evidence_steps`, `components.rule_families`: each with `id` and `enabled`.
- `components.merge`, `components.review_scope`: `enabled`.
- `components.list_policy.policy`: `member` (the member's own list or none), `none`, `unified-rank-v1` (one ranked list,
  `backend/app/triage/unified_list.py`), or `split:<list>` (another registered review/reference split of the language).
- `components.threat_model.mode`: `as-measured` (no cell policy: what the member did when it was measured), `cautious`
  or `trusted-environment`; the last one lists `assumptions`, each with an `id` and a stated `basis`.
- `components.safety_policy`: `null` or `shared-safety-v1` (`backend/app/triage/safety_policy.py`). A mode other than
  `as-measured` needs it.

The loader derives the member's real components from the member's config and refuses a manifest that declares a tool, a
rule, a pin, a step, a rule family, a scope or a list the member does not have. A cell cannot describe a pipeline that does
not run.

## Switches

A component that is switched off takes effect in one of these ways, recorded with every run:

| Mechanism | Meaning |
|---|---|
| `exact-config-key` | the keys the pinned code reads for the component are removed from a copy of the member's config; the pinned code decides by itself |
| `exact-input-filter` | the alerts of a detection source are removed before anything is merged |
| `exact-profile-field` | a field of a detection member (evidence pack, value evidence, cross-check, barriers) is set to none |
| `veto` | the rule family has no key of its own: units it filtered are put back under review afterwards; an upper bound on what the rule filters alone |
| `post-step` | a step of the cell layer after the member ran (unified list, merge-off view, safety policy) |

A component that is on while something it needs is off is `fail_closed`: it cannot filter. An evidence step needs its
detection source; a rule family needs its evidence steps and its second source. An evidence step that no enabled rule
family reads does not run. A cell with every detection source off is refused.

With every switch at the member's own value, mode `as-measured` and no safety policy, a cell is A2-equivalent: it changes
nothing, and its run writes the member's four files byte for byte.

## Rules

- A new cell is a new folder with a new ID. A cell that was used in a measurement is never edited.
- A cell that names a safety policy filters only what the policy lets stand: a unit whose evidence is not enough, whose
  proof is not stored or whose analysis step did not complete is kept in every mode.
- The review/reference split and the unified list only order what a reader meets; neither removes an alert, and neither
  counts as a reduction of false alerts.
- A candidate member built in another checkout is plugged in through `backend/app/scanners/candidates.py`: judged KEEP for
  a replay, selected by the owner for integration, identified by profile ID and manifest hash together.
