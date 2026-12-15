import { http, HttpResponse } from "msw";
import { env } from "@/config/env";
import { db } from "@/testing/mocks/db";
import { scanLifecycleOf, scanShown } from "@/testing/mocks/data-state";
import { listsDb, NO_VERDICTS } from "@/testing/mocks/lists-data";
import {
  countedScans,
  HAS_RESULT,
  isKnownProfile,
  profilesOf,
  verdictCounts,
} from "@/testing/mocks/scan-results";
import type { Schemas } from "@/types/api";

type Scan = Schemas["ScanRead"];
type ScanListItem = Schemas["ScanListItem"];

const STATUSES: Scan["status"][] = [
  "queued",
  "running",
  "completed",
  "partial",
  "failed",
  "interrupted",
  "cancelled",
];

function countsOf(scan: Scan): Schemas["UnitCounts"] | null {
  if (!HAS_RESULT.has(scan.status)) return null;
  const seeded = listsDb.counts[scan.id];
  if (seeded) return seeded;
  const dispositions = scan.disposition_counts;
  return {
    units: Object.values(scan.unit_counts).reduce((sum, n) => sum + n, 0),
    review: dispositions.review ?? 0,
    reference: dispositions.reference ?? 0,
    filtered: dispositions.filtered ?? 0,
    out_of_scope: dispositions.out_of_scope ?? 0,
  };
}

/**
 * A scan's verdict counts: seeded numbers when a test gave them (scans seeded without units), else
 * the verdicts recorded in the review mock, so a verdict posted during a test is counted.
 */
function verdictsOf(scan: Scan): Schemas["VerdictCounts"] {
  return listsDb.verdicts[scan.id] ?? verdictCounts(scan);
}

function toItem(scan: Scan): ScanListItem {
  const counts = countsOf(scan);
  const uploadName = listsDb.uploadNames[scan.id] ?? null;
  return {
    id: scan.id,
    project_id: scan.project_id,
    project_name:
      db.projects.find((project) => project.id === scan.project_id)?.name ??
      "Dự án",
    status: scan.status,
    profile: scan.profile,
    created_at: scan.created_at,
    started_at: scan.started_at,
    finished_at: scan.finished_at,
    error_message: scan.error_message,
    retry_of: listsDb.retryOf[scan.id] ?? null,
    lifecycle: scanLifecycleOf(scan),
    snapshot: {
      id: scan.snapshot.id,
      status: scan.snapshot.status,
      source_kind: uploadName ? "upload" : scan.snapshot.source_kind,
      source_coordinate: uploadName ? null : scan.snapshot.source_coordinate,
      upload_name: uploadName,
      sha256: scan.snapshot.sha256,
    },
    counts,
    verdicts: counts ? verdictsOf(scan) : null,
  };
}

function listScans(
  url: URL,
  projectId: string | null,
): Schemas["ScanListPage"] {
  const limit = Number(url.searchParams.get("limit") ?? 20);
  const offset = Number(url.searchParams.get("offset") ?? 0);
  const status = url.searchParams.get("status");
  const profile = url.searchParams.get("profile");
  const q = url.searchParams.get("q")?.toLowerCase();
  const direction = url.searchParams.get("sort") === "created_at" ? 1 : -1;

  const includeArchived = url.searchParams.get("include_archived") === "true";
  const matching = db.scans
    .filter((scan) => scanShown(scan, includeArchived, Boolean(projectId)))
    .map(toItem)
    .filter((scan) => !projectId || scan.project_id === projectId)
    .filter((scan) => !status || scan.status === status)
    .filter((scan) => !profile || scan.profile === profile)
    .filter(
      (scan) =>
        !q ||
        [
          scan.project_name,
          scan.snapshot.source_coordinate,
          scan.snapshot.upload_name,
          scan.profile,
        ].some((text) => text?.toLowerCase().includes(q)),
    )
    .sort(
      (a, b) =>
        direction *
        (a.created_at.localeCompare(b.created_at) || a.id.localeCompare(b.id)),
    );
  return {
    items: matching.slice(offset, offset + limit),
    total: matching.length,
    limit,
    offset,
  };
}

const NO_UNITS: Schemas["UnitCounts"] = {
  units: 0,
  review: 0,
  reference: 0,
  filtered: 0,
  out_of_scope: 0,
};

/** Scans by state and the counted results of `result` (backend `listing_service._totals`). */
function totals(scans: Scan[], result: Scan[]) {
  const units = { ...NO_UNITS };
  const verdicts = { ...NO_VERDICTS };
  for (const scan of result) {
    const counts = countsOf(scan);
    if (counts)
      for (const key of Object.keys(units) as (keyof typeof units)[])
        units[key] += counts[key];
    const scanVerdicts = verdictsOf(scan);
    for (const key of Object.keys(verdicts) as (keyof typeof verdicts)[])
      verdicts[key] += scanVerdicts[key];
  }
  const byStatus = Object.fromEntries(
    STATUSES.map((status) => [
      status,
      scans.filter((scan) => scan.status === status).length,
    ]),
  ) as Record<Scan["status"], number>;
  return {
    scans: { total: scans.length, ...byStatus },
    result_scans: result.length,
    snapshots_with_result: new Set(result.map((scan) => scan.snapshot.id)).size,
    units,
    verdicts,
  };
}

function overview(url: URL): Schemas["Overview"] {
  const projectId = url.searchParams.get("project_id");
  const profiles = profilesOf(url.searchParams);
  const scope = url.searchParams.get("scope") === "all" ? "all" : "latest";
  const scans = db.scans.filter(
    (scan) => !projectId || scan.project_id === projectId,
  );
  const result = countedScans(scope, projectId);
  const every = [...new Set(scans.map((scan) => scan.profile))].sort(
    (a, b) =>
      Number(a === null) - Number(b === null) ||
      (a ?? "").localeCompare(b ?? ""),
  );
  const of = (name: string | null) => ({
    scans: scans.filter((scan) => scan.profile === name),
    result: result.filter((scan) => scan.profile === name),
  });
  // A scan without a profile is only in "every profile" (backend `PROFILE IN (…)`).
  const chosen = (scan: (typeof scans)[number]) =>
    profiles === null ||
    (scan.profile !== null && profiles.includes(scan.profile));
  const selected = {
    scans: scans.filter(chosen),
    result: result.filter(chosen),
  };
  return {
    projects: projectId ? 1 : db.projects.length,
    snapshots: new Set(scans.map((scan) => scan.snapshot.id)).size,
    profile: profiles?.length === 1 ? profiles[0]! : null,
    profiles,
    scope,
    spans_profiles:
      new Set(selected.result.map((scan) => scan.profile)).size > 1,
    ...totals(selected.scans, selected.result),
    by_profile: every.map((name) => {
      const own = of(name);
      return { profile: name, ...totals(own.scans, own.result) };
    }),
  };
}

export const listsHandlers = [
  http.get(`${env.API_URL}/scans`, ({ request }) => {
    const url = new URL(request.url);
    listsDb.requests.push(`${url.pathname}${url.search}`);
    return HttpResponse.json(
      listScans(url, url.searchParams.get("project_id")),
    );
  }),
  http.get(
    `${env.API_URL}/projects/:projectId/scans`,
    ({ request, params }) => {
      const url = new URL(request.url);
      listsDb.requests.push(`${url.pathname}${url.search}`);
      if (!db.projects.some((project) => project.id === params.projectId))
        return HttpResponse.json(
          { detail: "Project not found" },
          { status: 404 },
        );
      return HttpResponse.json(listScans(url, String(params.projectId)));
    },
  ),
  http.get(`${env.API_URL}/scan-profiles`, ({ request }) => {
    const projectId = new URL(request.url).searchParams.get("project_id");
    const profiles = db.scans
      .filter((scan) => !projectId || scan.project_id === projectId)
      .map((scan) => scan.profile)
      .filter((profile): profile is string => Boolean(profile));
    return HttpResponse.json([...new Set(profiles)].sort());
  }),
  http.get(`${env.API_URL}/overview`, ({ request }) => {
    const url = new URL(request.url);
    listsDb.overviewRequests.push(`${url.pathname}${url.search}`);
    if (!(profilesOf(url.searchParams) ?? []).every(isKnownProfile))
      return HttpResponse.json(
        { detail: "Scan profile not found" },
        { status: 404 },
      );
    return HttpResponse.json(overview(url));
  }),
];
