import { expect, type Page } from "@playwright/test";
import { makeProject, makeScan, makeUnit } from "@/testing/mocks/db";
import type { Schemas } from "@/types/api";

/** Real-browser workflows with isolated HTTP fixtures; no backend/worker execution. */
export async function installBrowserApi(page: Page, { failed = false } = {}) {
  const project = makeProject({ name: "Dự án E2E", description: null });
  const scan = makeScan({
    project_id: project.id,
    error_message: failed ? "Archive integrity mismatch" : null,
    unit_counts: { P1: 1, P2: 1, U: 0, P3: 0, P4: 0 },
  });
  const units = [
    makeUnit({ path: "entry.js", priority: "P1" }),
    makeUnit({ path: "other.js", priority: "P2", tools: ["semgrep"] }),
  ];
  units[0].findings[0].raw_result = {
    codeFlows: [
      {
        threadFlows: [
          {
            locations: [
              {
                location: {
                  physicalLocation: {
                    artifactLocation: { uri: "entry.js" },
                    region: { startLine: 2 },
                  },
                  message: { text: "User input" },
                },
              },
              {
                location: {
                  physicalLocation: {
                    artifactLocation: { uri: "entry.js" },
                    region: { startLine: 12 },
                  },
                  message: { text: "Command sink" },
                },
              },
            ],
          },
        ],
      },
    ],
  };
  let scanRequests = 0;
  let unitRequests = 0;
  let createRequests = 0;
  let scanInput: Schemas["ScanCreate"] | undefined;
  const unhandled: string[] = [];
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname.replace("/api/v1", "");
    const reply = (json: unknown, status = 200) =>
      route.fulfill({ status, json });
    if (path === "/health/ready")
      return reply({
        status: "ok",
        checks: { postgres: "ok", redis: "ok", storage: "ok", worker: "ok" },
        workers: [],
      } satisfies Schemas["Readiness"]);
    if (path === `/projects/${project.id}`) return reply(project);
    if (
      path === `/projects/${project.id}/scans` &&
      request.method() === "POST"
    ) {
      createRequests++;
      scanInput = request.postDataJSON() as Schemas["ScanCreate"];
      return reply(
        {
          scan_id: scan.id,
          snapshot_id: scan.snapshot.id,
          status: "queued",
        } satisfies Schemas["ScanAccepted"],
        202,
      );
    }
    if (path === `/scans/${scan.id}`) {
      const statuses = failed ? ["failed"] : ["queued", "running", "completed"];
      const status = statuses[Math.min(scanRequests++, statuses.length - 1)];
      return reply({ ...scan, status });
    }
    if (path === `/scans/${scan.id}/units`) {
      unitRequests++;
      const tier = url.searchParams.get("tier");
      const tool = url.searchParams.get("tool");
      const limit = Number(url.searchParams.get("limit") ?? 20);
      const offset = Number(url.searchParams.get("offset") ?? 0);
      const items = units.filter(
        (unit) =>
          (!tier || unit.priority === tier) &&
          (!tool || unit.tools.includes(tool)),
      );
      return reply({
        items: items.slice(offset, offset + limit),
        limit,
        offset,
        total: items.length,
      } satisfies Schemas["UnitPage"]);
    }
    if (path === `/scans/${scan.id}/report`)
      return reply({
        scan_id: scan.id,
        status: "completed",
        profile: scan.profile,
        profile_sha256: "f".repeat(64),
        policy_version: scan.policy_version,
        reconciler_version: scan.reconciler_version,
        snapshot: scan.snapshot,
        started_at: scan.started_at,
        finished_at: scan.finished_at,
        tool_versions: {},
        steps: {},
        raw_alerts: { codeql: 1, semgrep: 2 },
        stages: {
          raw_alerts: 3,
          evidence_results: 0,
          detection_alerts: 3,
          unranked_alerts: 0,
          units: units.length,
          candidates: units.length,
          main_list: units.length,
          filtered: 0,
          out_of_scope: 0,
          reference: 0,
          demoted: 0,
        },
        sources: {
          codeql: { candidates: 1, only: 0 },
          semgrep: { candidates: 2, only: 1 },
        },
        main_list_by_priority: { P1: 1, P2: 1, U: 0, P3: 0, P4: 0 },
        filtered_by_rule: {},
        families: [],
        composition: null,
        candidates: [],
      } satisfies Schemas["ScanReport"]);
    const unit = units.find(
      (unit) => path === `/scans/${scan.id}/units/${unit.id}`,
    );
    if (unit) return reply(unit);
    // A profile without a safety policy: the API answers 404 and the page shows no policy card.
    if (path === `/scans/${scan.id}/policy`)
      return reply(
        {
          detail:
            "This scan's profile names no safety policy; no policy summary or evidence dossier was stored for it",
        },
        404,
      );
    // The review sheet (a reviewer's verdicts): none recorded in this fixture.
    if (path === `/scans/${scan.id}/reviews`)
      return reply({
        scan_id: scan.id,
        scan_status: scan.status,
        profile: scan.profile,
        counts: {
          units: 0,
          review_list: 0,
          reviewed: 0,
          reviewed_on_review_list: 0,
          confirmed: 0,
          false_positive: 0,
          uncertain: 0,
        },
        items: [],
      } satisfies Schemas["ScanReviewSheet"]);
    const reviewed = units.find(
      (unit) => path === `/scans/${scan.id}/units/${unit.id}/reviews`,
    );
    if (reviewed)
      return reply({
        unit_id: reviewed.id,
        unit_key: reviewed.unit_key,
        current: null,
        history: [],
      } satisfies Schemas["UnitReviewHistory"]);
    unhandled.push(`${request.method()} ${path}`);
    return reply({ detail: "Unexpected browser test API request" }, 500);
  });
  return {
    project,
    scan,
    units,
    get scanRequests() {
      return scanRequests;
    },
    get unitRequests() {
      return unitRequests;
    },
    get createRequests() {
      return createRequests;
    },
    get scanInput() {
      return scanInput;
    },
    assertHandled() {
      expect(unhandled).toEqual([]);
    },
  };
}
