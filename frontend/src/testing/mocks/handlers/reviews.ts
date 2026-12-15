import { http, HttpResponse } from "msw";
import { env } from "@/config/env";
import { db } from "@/testing/mocks/db";
import {
  addReview,
  reviewDb,
  reviewsOf,
  type StoredReview,
} from "@/testing/mocks/review-data";
import {
  bucketOf,
  countedScans,
  isKnownProfile,
  HAS_RESULT,
  resultUnits,
  reviewedUnits,
  verdictCounts,
} from "@/testing/mocks/scan-results";
import type { Schemas } from "@/types/api";

type Scan = Schemas["ScanRead"];
type Unit = (typeof db.units)[string][number];
type Verdict = Schemas["UnitReviewRead"]["verdict"];

// Mirrors backend review_schemas.py and core/filtering.py.
const VERDICTS: Verdict[] = ["confirmed", "false_positive", "uncertain"];
const NOTE_MAX = 4000;
const REVIEWER_MAX = 120;
const TIER_ORDER = ["P1", "P2", "U", "P3", "P4"];

const notFound = (detail: string) =>
  HttpResponse.json({ detail }, { status: 404 });

const BUCKET_RANK: Record<string, number> = { review: 0, reference: 1 };

function current(scanId: string, unitKey: string): StoredReview | undefined {
  return reviewsOf(scanId, unitKey)[0];
}

function read(review: StoredReview, unitId: string) {
  return {
    id: review.id,
    scan_id: review.scan_id,
    unit_id: unitId,
    unit_key: review.unit_key,
    verdict: review.verdict,
    note: review.note,
    reviewer: review.reviewer,
    created_at: review.created_at,
  } satisfies Schemas["UnitReviewRead"];
}

function byQueue(a: Unit, b: Unit) {
  return (
    TIER_ORDER.indexOf(a.priority) - TIER_ORDER.indexOf(b.priority) ||
    a.unit_key.localeCompare(b.unit_key)
  );
}

function sheet(scan: Scan): Schemas["ScanReviewSheet"] {
  const units = resultUnits(scan);
  const reviewed = reviewedUnits(scan).sort((a, b) => byQueue(a.unit, b.unit));
  return {
    scan_id: scan.id,
    scan_status: scan.status,
    profile: scan.profile,
    counts: {
      units: units.length,
      review_list: units.filter((unit) => bucketOf(unit) === "review").length,
      ...verdictCounts(scan),
    },
    items: reviewed.map(({ unit, review }) => ({
      unit_id: unit.id,
      unit_key: unit.unit_key,
      path: unit.path,
      start_line: unit.start_line,
      analysis_family: unit.analysis_family,
      cwe: unit.cwe,
      priority: unit.priority,
      disposition: unit.disposition,
      bucket: bucketOf(unit),
      tools: unit.tools,
      verdict: review.verdict,
      note: review.note,
      reviewer: review.reviewer,
      reviewed_at: review.created_at,
    })),
  };
}

function aggregateUnit(scan: Scan, unit: Unit): Schemas["AggregateUnit"] {
  const verdict = current(scan.id, unit.unit_key);
  return {
    id: unit.id,
    unit_key: unit.unit_key,
    path: unit.path,
    start_line: unit.start_line,
    end_line: unit.end_line,
    start_column: unit.start_column,
    end_column: unit.end_column,
    sink_kind: unit.sink_kind,
    argument_role: unit.argument_role,
    mapping_status: unit.mapping_status,
    priority: unit.priority,
    decision_id: unit.decision_id,
    reason: unit.reason,
    tools: unit.tools,
    disposition: unit.disposition,
    candidate_key: unit.candidate_key,
    filter_rule: unit.filter_rule,
    analysis_family: unit.analysis_family,
    cwe: unit.cwe,
    evidence_state: unit.evidence_state,
    kept_because: unit.kept_because,
    review_list: unit.review_list,
    scan: {
      id: scan.id,
      status: scan.status,
      profile: scan.profile,
      created_at: scan.created_at,
      project_id: scan.project_id,
      project_name:
        db.projects.find((project) => project.id === scan.project_id)?.name ??
        "Dự án",
      snapshot: {
        id: scan.snapshot.id,
        status: scan.snapshot.status,
        source_kind: scan.snapshot.source_kind,
        source_coordinate: scan.snapshot.source_coordinate,
        upload_name: null,
        sha256: scan.snapshot.sha256,
      },
    },
    current_verdict: verdict
      ? {
          verdict: verdict.verdict,
          note: verdict.note,
          reviewer: verdict.reviewer,
          created_at: verdict.created_at,
        }
      : null,
  };
}

function listUnits(url: URL): Schemas["AggregateUnitPage"] {
  const search = url.searchParams;
  const list = search.get("list");
  const family = search.get("family");
  const tier = search.get("tier");
  const tool = search.get("tool");
  const verdict = search.get("verdict");
  const q = search.get("q")?.toLowerCase();
  const limit = Number(search.get("limit") ?? 50);
  const offset = Number(search.get("offset") ?? 0);
  const rows = countedScans(
    search.get("scope") ?? "latest",
    search.get("project_id"),
    search.get("profile"),
  )
    .flatMap((scan) => resultUnits(scan).map((unit) => ({ scan, unit })))
    .filter(
      ({ scan, unit }) =>
        (!list || bucketOf(unit) === list) &&
        (!family || unit.analysis_family === family) &&
        (!tier || unit.priority === tier) &&
        (!tool ||
          unit.tools.some(
            (name) => name === tool || name.startsWith(`${tool}-`),
          )) &&
        (!verdict ||
          (verdict === "unreviewed"
            ? !current(scan.id, unit.unit_key)
            : current(scan.id, unit.unit_key)?.verdict === verdict)) &&
        (!q || (unit.path ?? "").toLowerCase().includes(q)),
    )
    // Review list first, then reference, then the others; each by tier, then newest scan.
    .sort(
      (a, b) =>
        (BUCKET_RANK[bucketOf(a.unit)] ?? 2) -
          (BUCKET_RANK[bucketOf(b.unit)] ?? 2) ||
        TIER_ORDER.indexOf(a.unit.priority) -
          TIER_ORDER.indexOf(b.unit.priority) ||
        b.scan.created_at.localeCompare(a.scan.created_at) ||
        a.scan.id.localeCompare(b.scan.id) ||
        a.unit.unit_key.localeCompare(b.unit.unit_key),
    );
  return {
    items: rows
      .slice(offset, offset + limit)
      .map(({ scan, unit }) => aggregateUnit(scan, unit)),
    total: rows.length,
    limit,
    offset,
  };
}

function invalid(field: string, msg: string) {
  return HttpResponse.json(
    { detail: [{ type: "value_error", loc: ["body", field], msg }] },
    { status: 422 },
  );
}

/** A text field as backend InputSchema + BlankToNone reads it: stripped, blank becomes null. */
function text(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

export const reviewsHandlers = [
  http.get(`${env.API_URL}/units`, ({ request }) => {
    const url = new URL(request.url);
    reviewDb.unitRequests.push(`${url.pathname}${url.search}`);
    const projectId = url.searchParams.get("project_id");
    if (projectId && !db.projects.some((project) => project.id === projectId))
      return notFound("Project not found");
    const profile = url.searchParams.get("profile");
    if (profile && !isKnownProfile(profile))
      return notFound("Scan profile not found");
    return HttpResponse.json(listUnits(url));
  }),
  http.get(`${env.API_URL}/scans/:scanId/reviews`, ({ params }) => {
    const scan = db.scans.find((scan) => scan.id === params.scanId);
    reviewDb.sheetRequests.push(String(params.scanId));
    return scan ? HttpResponse.json(sheet(scan)) : notFound("Scan not found");
  }),
  http.get(
    `${env.API_URL}/scans/:scanId/units/:unitId/reviews`,
    ({ params }) => {
      const scan = db.scans.find((scan) => scan.id === params.scanId);
      if (!scan) return notFound("Scan not found");
      const unit = resultUnits(scan).find((unit) => unit.id === params.unitId);
      if (!unit) return notFound("Location unit not found in this scan");
      const history = reviewsOf(scan.id, unit.unit_key).map((review) =>
        read(review, unit.id),
      );
      return HttpResponse.json({
        unit_id: unit.id,
        unit_key: unit.unit_key,
        current: history[0] ?? null,
        history,
      } satisfies Schemas["UnitReviewHistory"]);
    },
  ),
  http.post(
    `${env.API_URL}/scans/:scanId/units/:unitId/reviews`,
    async ({ params, request }) => {
      const scan = db.scans.find((scan) => scan.id === params.scanId);
      if (!scan) return notFound("Scan not found");
      if (!HAS_RESULT.has(scan.status))
        return HttpResponse.json(
          {
            detail:
              "Only a unit of a completed or partial scan can be reviewed",
          },
          { status: 409 },
        );
      const unit = resultUnits(scan).find((unit) => unit.id === params.unitId);
      if (!unit) return notFound("Location unit not found in this scan");
      const body = (await request.json()) as Record<string, unknown>;
      const extra = Object.keys(body).find(
        (key) => !["verdict", "note", "reviewer"].includes(key),
      );
      if (extra) return invalid(extra, "Extra inputs are not permitted");
      if (!VERDICTS.includes(body.verdict as Verdict))
        return invalid(
          "verdict",
          "Input should be 'confirmed', 'false_positive' or 'uncertain'",
        );
      const note = text(body.note);
      const reviewer = text(body.reviewer);
      if (note && note.length > NOTE_MAX)
        return invalid(
          "note",
          `String should have at most ${NOTE_MAX} characters`,
        );
      if (reviewer && reviewer.length > REVIEWER_MAX)
        return invalid(
          "reviewer",
          `String should have at most ${REVIEWER_MAX} characters`,
        );
      const review = addReview({
        scan_id: scan.id,
        unit_key: unit.unit_key,
        verdict: body.verdict as Verdict,
        note,
        reviewer,
      });
      return HttpResponse.json(read(review, unit.id), { status: 201 });
    },
  ),
];
