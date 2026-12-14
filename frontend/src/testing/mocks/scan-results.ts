import { db } from "@/testing/mocks/db";
import { reviewsOf } from "@/testing/mocks/review-data";
import type { Schemas } from "@/types/api";

/**
 * What the list, overview and review handlers share about a scan's stored result, so they count
 * the same units the same way (backend `result_filters` and `aggregate.py`).
 */

type Scan = Schemas["ScanRead"];
type Unit = (typeof db.units)[string][number];
type Verdict = Schemas["UnitReviewRead"]["verdict"];

// Only a scan that finished with a stored result has units and counts (completed or partial).
export const HAS_RESULT = new Set<Scan["status"]>(["completed", "partial"]);

/** The list a unit sits on, as the API counts it: review, reference, filtered or out of scope. */
export function bucketOf(unit: Unit): Schemas["ReviewSheetItem"]["bucket"] {
  if (unit.disposition !== "review") return unit.disposition;
  return unit.review_list?.list === "reference" ? "reference" : "review";
}

/** The units of a scan's stored result; a scan without a result has none. */
export function resultUnits(scan: Scan): Unit[] {
  return HAS_RESULT.has(scan.status) ? (db.units[scan.id] ?? []) : [];
}

/**
 * The newest scan with a result of each (snapshot, profile), ties on `created_at` broken by the
 * higher id as the backend's `ORDER BY created_at DESC, id DESC`; `all` keeps every such scan.
 * The same code is never counted twice in the default scope.
 */
export function countedScans(scope: string, projectId: string | null): Scan[] {
  const withResult = db.scans.filter(
    (scan) =>
      HAS_RESULT.has(scan.status) &&
      (!projectId || scan.project_id === projectId),
  );
  if (scope === "all") return withResult;
  const newest = new Map<string, Scan>();
  for (const scan of withResult) {
    const key = `${scan.snapshot.id}/${scan.profile}`;
    const kept = newest.get(key);
    if (
      !kept ||
      scan.created_at > kept.created_at ||
      (scan.created_at === kept.created_at && scan.id > kept.id)
    )
      newest.set(key, scan);
  }
  return [...newest.values()];
}

/** The current (newest) verdict of each unit of a scan's result that has one. */
export function reviewedUnits(scan: Scan) {
  return resultUnits(scan).flatMap((unit) => {
    const review = reviewsOf(scan.id, unit.unit_key)[0];
    return review ? [{ unit, review }] : [];
  });
}

/** A scan's verdict counts from the verdicts recorded (seeded or posted) in the review mock. */
export function verdictCounts(scan: Scan): Schemas["VerdictCounts"] {
  const reviewed = reviewedUnits(scan);
  const count = (verdict: Verdict) =>
    reviewed.filter(({ review }) => review.verdict === verdict).length;
  return {
    reviewed: reviewed.length,
    reviewed_on_review_list: reviewed.filter(
      ({ unit }) => bucketOf(unit) === "review",
    ).length,
    confirmed: count("confirmed"),
    false_positive: count("false_positive"),
    uncertain: count("uncertain"),
  };
}
