# Cell configurations — addendum 1 to schema 1 (2026-12-01)

`CELLS.md` is pinned by every cell manifest and is not edited. This file describes what the loader
(`backend/app/scanners/cells.py`) accepts in addition; every key below is optional, and a manifest that uses none of them
loads exactly as before, with the same hash.

## Added keys and values

- `components.threat_model.analysis_assumptions`: `blocking` (the default) or `recorded`. Only with a safety policy; the
  `as-measured` mode refuses it. It says how the cell reads an assumption that is NOT about the runtime — a model the rule
  declares, or a limit of its evidence. `blocking`: the unit is conditionally safe, like under any other assumption.
  `recorded`: the assumption is one of the rule's own conditions, kept and shown with the decision, and a unit that rests
  on such conditions only counts as safe on evidence. The two threat-model modes and the three evidence states are
  unchanged; an assumption about the runtime is never covered by this key.
- `components.list_policy.policy`: `unified-list-v0` (list variant L0: one list, no ranking, the number of tools is not
  used) and `unified-rank-v2` (list variant L1: one list ranked by the mechanism and the independent pieces of the
  evidence), beside `member` (L2: the member's own lists), `none`, `unified-rank-v1` and `split:<list>`.

## Added rules

- A detection source that is switched off never lets a rule filter on less evidence: a unit at whose place an alert of
  that source sat is kept; when a whole tool is off and did not run, no filter of the run stands. Both are recorded as
  `cell_switch` with the mechanism `veto`, and the removed alerts are listed in the run record.
- A composite of cells refuses a cell that switches a whole tool off while another cell of the same language reads that
  tool: a language's scanners run once, by the language's first member.
- Configuration variants prepared for comparison are built from a pinned cell by `backend/app/scanners/cell_variants.py`
  (`CATALOGUE`); a variant is a new, unpinned cell and never replaces its base. A cell whose enabled rule families include
  one that is kept outside the main scan configurations (`cell_variants.outside_main`) is an experimental configuration.
- A minimal configuration is a development baseline: fewer components, less time or less to read is never a reduction of
  false alerts.

## Cell added

`cell-cwe78-python-a2-deep-v0.1`: the Python part of `command-injection-v0.12` as measured (Joern, rule G9), the base of
the variants `no-joern-g9` and `confirmation-*`.
