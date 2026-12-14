import type { Schemas } from "@/types/api";

type Dossier = Schemas["UnitDossier"];

/**
 * Policy state served by the MSW handlers: the scans whose profile names a safety policy and the
 * dossiers stored per unit. Absent means the API answers 404, as for any other profile. Tests that
 * seed it call `resetPolicyDb` first (the shared `resetDb` does not know it).
 */
export const policyDb = {
  policies: {} as Record<string, Schemas["ScanPolicy"]>,
  dossiers: {} as Record<string, Dossier>,
  /** Scan IDs of every /policy request, so a test can count them. */
  policyRequests: [] as string[],
};

export function resetPolicyDb() {
  policyDb.policies = {};
  policyDb.dossiers = {};
  policyDb.policyRequests = [];
}

export function makePolicy(
  scanId: string,
  overrides: Partial<Schemas["ScanPolicy"]> = {},
): Schemas["ScanPolicy"] {
  return {
    scan_id: scanId,
    scan_status: "completed",
    complete: true,
    profile: "minimal-v0.2",
    policy: "shared-safety-v1",
    mode: "cautious",
    rule_proposals: 6,
    states: { safe_on_evidence: 2, conditional: 3, not_enough_evidence: 1 },
    filtered_counts: {
      on_evidence: 2,
      under_declared_assumptions: 3,
      under_recorded_rule_conditions: 0,
      state_not_derived: 0,
    },
    kept_by_policy: 1,
    languages: {},
    ...overrides,
  };
}

/** The dossier of one unit as the API serves it (evidence-dossier-v1), with an optional state. */
export function makeDossier(
  unitId: string,
  options: {
    state: "safe_on_evidence" | "conditional" | "not_enough_evidence" | null;
    path?: string;
    line?: number;
    list?: "review" | "reference" | null;
    assumptions?: Record<string, unknown>[];
    gaps?: string[];
    extra?: Record<string, unknown>;
  },
): Dossier {
  const path = options.path ?? "app.py";
  const line = options.line ?? 62;
  const proposed = options.state !== null;
  const filtered = options.state === "safe_on_evidence";
  const assumptions = options.assumptions ?? [];
  const gaps = options.gaps ?? [];
  return {
    unit_id: unitId,
    scan_status: "completed",
    disposition: filtered ? "filtered" : "review",
    dossier: {
      schema: "evidence-dossier-v1",
      unit_id: "a".repeat(64),
      family: "command-injection",
      language: "python",
      member: "command-injection-py-min-v0.1",
      sources: [
        {
          raw_id: "bandit:0:1",
          tool: "bandit",
          rule_id: "B603",
          origin: "upstream",
          kind: "audit",
          audit_oriented: true,
          query: null,
        },
      ],
      location: {
        path,
        start_line: line,
        end_line: line,
        basis: "sink_span",
        sink_kind: "subprocess.run",
        callee: "subprocess.run",
      },
      code_evidence: [
        { kind: "alert_region", path, line, from: "bandit:0:1" },
        {
          kind: "constant",
          path,
          line,
          from: "constant_argv_v1",
          text: '"/usr/bin/id"',
        },
      ],
      conditions: [
        {
          kind: "rule_condition",
          rule: "G8_CONSTANT_ARGV",
          text: "trusted runtime, executable search path and environment (A1)",
        },
        ...assumptions.map((item) => ({
          kind: "assumption_must_hold",
          id: item.id,
          applies_to: item.applies_to,
          declared: item.declared,
        })),
        ...gaps.map((gap) => ({ kind: "evidence_missing", id: gap })),
      ],
      assumptions,
      coverage: {
        state: "complete",
        file_complete: true,
        files: {},
        steps: { bandit: "completed", "sink-locator": "completed" },
      },
      priority: {
        list: options.list === undefined ? "review" : options.list,
        list_rule: "evidence-list-py-v1",
        list_reason: null,
        tier: "P3",
        tier_reason: "Cần rà soát thủ công",
        rank: null,
      },
      decision: {
        final: filtered ? "filtered" : "review",
        differs_from_rule_proposal: proposed && !filtered,
        rule_proposal: {
          decision: proposed ? "filter" : "keep",
          rules: proposed ? ["G8_CONSTANT_ARGV"] : [],
          kept_because: proposed ? [] : ["no_refuting_evidence"],
        },
        policy: {
          version: "shared-safety-v1",
          mode: "cautious",
          decision: filtered ? "filtered" : "kept",
          code: filtered ? "safe_on_evidence" : "rule_kept",
          state: options.state,
          evidence_state: options.state,
        },
      },
      ...options.extra,
    },
    policy_decision: proposed
      ? { state: options.state, assumptions, gaps, version: "shared-safety-v1" }
      : null,
  };
}
