import { http, HttpResponse } from "msw";
import { env } from "@/config/env";
import { scanLifecycleOf } from "@/testing/mocks/data-state";
import { db, makeScan } from "@/testing/mocks/db";
import type { Schemas } from "@/types/api";

export const scansHandlers = [
  http.post(
    `${env.API_URL}/projects/:projectId/scans`,
    async ({ request, params }) => {
      if (!db.projects.some((project) => project.id === params.projectId))
        return HttpResponse.json(
          { detail: "Project not found" },
          { status: 404 },
        );
      const input = (await request.json()) as Schemas["ScanCreate"];
      const scan = makeScan({
        project_id: String(params.projectId),
        status: "queued",
        started_at: null,
        finished_at: null,
        profile: input.profile,
        tool_runs: [],
      });
      db.scans.push(scan);
      const accepted: Schemas["ScanAccepted"] = {
        scan_id: scan.id,
        snapshot_id: scan.snapshot.id,
        status: scan.status,
      };
      return HttpResponse.json(accepted, { status: 202 });
    },
  ),
  http.get(`${env.API_URL}/scans/:scanId`, ({ params }) => {
    const scan = db.scans.find((scan) => scan.id === params.scanId);
    return scan
      ? HttpResponse.json({ ...scan, lifecycle: scanLifecycleOf(scan) })
      : HttpResponse.json({ detail: "Scan not found" }, { status: 404 });
  }),
  http.post(`${env.API_URL}/scans/:scanId/cancel`, ({ params }) => {
    const scan = db.scans.find((scan) => scan.id === params.scanId);
    if (!scan)
      return HttpResponse.json({ detail: "Scan not found" }, { status: 404 });
    if (scan.status !== "queued" && scan.status !== "running")
      return HttpResponse.json(
        {
          detail: `Only a queued or running scan can be cancelled; this one is ${scan.status}`,
        },
        { status: 409 },
      );
    Object.assign(scan, {
      status: "cancelled",
      finished_at: "2026-10-08T00:00:20Z",
      error_message:
        "Cancelled by the user before the scan finished; no result was stored.",
      lease_expires_at: null,
    } satisfies Partial<Schemas["ScanRead"]>);
    return HttpResponse.json(scan);
  }),
  http.post(`${env.API_URL}/scans/:scanId/retry`, ({ params }) => {
    const scan = db.scans.find((scan) => scan.id === params.scanId);
    if (!scan)
      return HttpResponse.json({ detail: "Scan not found" }, { status: 404 });
    const existing = db.scans.find((other) => other.retry_of === scan.id);
    const retry =
      existing ??
      makeScan({
        project_id: scan.project_id,
        profile: scan.profile,
        snapshot: scan.snapshot,
        status: "queued",
        started_at: null,
        finished_at: null,
        tool_runs: [],
        retry_of: scan.id,
      });
    if (!existing) {
      if (!["failed", "interrupted", "cancelled"].includes(scan.status))
        return HttpResponse.json(
          {
            detail: `Only a failed, interrupted or cancelled scan can be started again; this one is ${scan.status}`,
          },
          { status: 409 },
        );
      db.scans.push(retry);
      scan.retried_by = retry.id;
    }
    const accepted: Schemas["ScanAccepted"] = {
      scan_id: retry.id,
      snapshot_id: retry.snapshot.id,
      status: retry.status,
    };
    return HttpResponse.json(accepted, { status: 202 });
  }),
  http.get(`${env.API_URL}/scans/:scanId/units`, ({ params, request }) => {
    const scan = db.scans.find((scan) => scan.id === params.scanId);
    if (!scan)
      return HttpResponse.json({ detail: "Scan not found" }, { status: 404 });
    const search = new URL(request.url).searchParams;
    const tier = search.get("tier");
    const tool = search.get("tool");
    const disposition = search.get("disposition");
    const family = search.get("family");
    const reviewList = search.get("review_list");
    const limit = Number(search.get("limit") ?? 20);
    const offset = Number(search.get("offset") ?? 0);
    const selected = (db.units[String(params.scanId)] ?? []).filter(
      (unit) =>
        (!tier || unit.priority === tier) &&
        (!tool || unit.tools.includes(tool)) &&
        (!disposition || unit.disposition === disposition) &&
        (!family || unit.analysis_family === family) &&
        // A review unit of a scan written without lists stays on the review list.
        (!reviewList ||
          (reviewList === "reference"
            ? unit.review_list?.list === "reference"
            : unit.disposition === "review" &&
              unit.review_list?.list !== "reference")),
    );
    // Seeded units are in evidence order when they carry review_order; the queue order is
    // their queue_position, without the record (as the server answers).
    const rank = (unit: (typeof selected)[number]) =>
      unit.disposition !== "review"
        ? 2
        : unit.review_list?.list === "reference"
          ? 1
          : 0;
    const units =
      search.get("order") === "placement"
        ? [...selected]
            .sort(
              (a, b) =>
                rank(a) - rank(b) ||
                (a.review_order?.queue_position ?? 0) -
                  (b.review_order?.queue_position ?? 0),
            )
            .map((unit) => ({ ...unit, review_order: null }))
        : (search.get("order") ?? scan.review_order) === "evidence"
          ? selected
          : [...selected]
              .sort(
                (a, b) =>
                  (a.review_order?.queue_position ?? 0) -
                  (b.review_order?.queue_position ?? 0),
              )
              .map((unit) => ({ ...unit, review_order: null }));
    const page: Schemas["UnitPage"] = {
      items: units.slice(offset, offset + limit),
      total: units.length,
      limit,
      offset,
    };
    return HttpResponse.json(page);
  }),
  http.get(`${env.API_URL}/scans/:scanId/report`, ({ params }) => {
    const scan = db.scans.find((scan) => scan.id === params.scanId);
    if (!scan)
      return HttpResponse.json({ detail: "Scan not found" }, { status: 404 });
    const units = db.units[scan.id] ?? [];
    const filtered = units.filter((unit) => unit.disposition === "filtered");
    const outside = units.filter((unit) => unit.disposition === "out_of_scope");
    const refs = units.filter((unit) => unit.review_list?.list === "reference");
    const tools = [...new Set(units.flatMap((unit) => unit.tools))].sort();
    const evidence = db.results[scan.id]?.evidence_results ?? 0;
    const unranked = db.results[scan.id]?.unranked_alerts ?? 0;
    const report: Schemas["ScanReport"] = {
      scan_id: scan.id,
      status: scan.status,
      profile: scan.profile,
      profile_sha256: "f".repeat(64),
      policy_version: scan.policy_version,
      reconciler_version: scan.reconciler_version,
      snapshot: scan.snapshot,
      started_at: scan.started_at,
      finished_at: scan.finished_at,
      tool_versions: {},
      steps: {
        javascript: { codeql: { status: "completed", seconds: 12.34 } },
      },
      raw_alerts: Object.fromEntries(tools.map((tool) => [tool, 1])),
      stages: {
        raw_alerts: units.length + 1 + evidence + unranked,
        evidence_results: evidence,
        detection_alerts: units.length + 1 + unranked,
        unranked_alerts: unranked,
        units: units.length,
        candidates: units.length,
        main_list:
          units.length - filtered.length - outside.length - refs.length,
        filtered: filtered.length,
        out_of_scope: outside.length,
        reference: refs.length,
        demoted: 0,
      },
      sources: Object.fromEntries(
        tools.map((tool) => [
          tool,
          {
            candidates: units.filter((unit) => unit.tools.includes(tool))
              .length,
            only: units.filter(
              (unit) => unit.tools.length === 1 && unit.tools[0] === tool,
            ).length,
          },
        ]),
      ),
      main_list_by_priority: { P1: 0, P2: 0, U: 0, P3: 0, P4: 0 },
      filtered_by_rule: Object.fromEntries(
        filtered.map((unit) => [unit.filter_rule ?? "unspecified", 1]),
      ),
      families: scan.families.map((family) => {
        const mine = units.filter(
          (unit) => unit.analysis_family === family.family,
        );
        const gone = mine.filter((unit) => unit.disposition === "filtered");
        const away = mine.filter((unit) => unit.disposition === "out_of_scope");
        const refs = mine.filter(
          (unit) => unit.review_list?.list === "reference",
        );
        return {
          family: family.family,
          cwe: family.cwe,
          label: family.label,
          raw_alerts: mine.length,
          evidence_results: 0,
          detection_alerts: mine.length,
          units: mine.length,
          candidates: mine.length,
          main_list: mine.length - gone.length - away.length - refs.length,
          filtered: gone.length,
          out_of_scope: away.length,
          reference: refs.length,
          // One mock unit per file outside the scope; mock units carry no language.
          out_of_scope_files: away.map((unit) => ({
            path: unit.path ?? "",
            language: null,
            scope: "review-scope-v1",
            reason: "mã kiểm thử",
            candidates: 1,
            raw_alerts: unit.tools.length,
            tools: unit.tools,
          })),
          main_list_by_priority: { P1: 0, P2: 0, U: 0, P3: 0, P4: 0 },
          filtered_by_rule: {},
          evidence_states: {},
          // Mock units carry no language; each row repeats its run's own counts.
          languages: family.runs.map((run) => ({
            language: run.language,
            profile_id: run.profile_id ?? family.profile_id,
            status: run.status,
            detection_alerts: run.units,
            candidates: run.units,
            main_list: run.review,
            filtered: run.filtered,
            out_of_scope: run.out_of_scope,
            reference: run.reference,
          })),
        };
      }),
      composition: null,
      candidates: [],
    };
    return HttpResponse.json(report);
  }),
  http.get(`${env.API_URL}/scans/:scanId/compare/:baselineId`, ({ params }) => {
    const comparison =
      db.comparisons[`${String(params.scanId)}/${String(params.baselineId)}`];
    if (!comparison)
      return HttpResponse.json(
        {
          detail:
            "The scans read different snapshots (archive SHA-256 differs)",
        },
        { status: 409 },
      );
    return HttpResponse.json(comparison);
  }),
  http.get(`${env.API_URL}/scans/:scanId/report.sarif`, ({ params }) => {
    const sarif = db.sarif[String(params.scanId)];
    if (!sarif)
      return HttpResponse.json({ detail: "Scan not found" }, { status: 404 });
    return HttpResponse.json(sarif);
  }),
  http.get(`${env.API_URL}/scans/:scanId/units/:unitId`, ({ params }) => {
    const unit = db.units[String(params.scanId)]?.find(
      (unit) => unit.id === params.unitId,
    );
    return unit
      ? HttpResponse.json(unit)
      : HttpResponse.json({ detail: "Unit not found" }, { status: 404 });
  }),
  http.get(
    `${env.API_URL}/scans/:scanId/units/:unitId/assumptions`,
    ({ params }) => {
      const unit = db.units[String(params.scanId)]?.find(
        (unit) => unit.id === params.unitId,
      );
      if (!unit)
        return HttpResponse.json({ detail: "Unit not found" }, { status: 404 });
      const seeded = db.assumptions[unit.id];
      const view: Schemas["UnitAssumptions"] = seeded ?? {
        unit_id: unit.id,
        disposition: unit.disposition,
        version: "filter-assumptions-v1",
        forms_version: "exec-forms-v1",
        reading: "posix",
        applies: unit.disposition === "filtered",
        modelled: false,
        state: null,
        rules: unit.filter_rule ? [unit.filter_rule] : [],
        family: unit.analysis_family,
        weakness_scope: [],
        validity_scope: null,
        evidence: [],
        assumptions: [],
        gaps: [],
        checked: [],
        forms: [],
        recorded_marker: null,
        kept_because: unit.kept_because,
      };
      return HttpResponse.json(view);
    },
  ),
];
