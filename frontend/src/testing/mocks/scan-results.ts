import { SCAN_PROFILES } from "@/features/scans/api/create-scan";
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

// Profiles the API registers (backend core/config.py scan_profiles): the form's and the API-only
// ones. A profile filter naming none of them and no profile of a stored scan answers 404.
const REGISTERED_PROFILES = new Set<string>([
  ...Object.keys(SCAN_PROFILES),
  "minimal-v0.1",
  "multi-cwe-v0.31",
  "multi-cwe-v0.32",
]);

/** As the backend's `is_known_profile`: registered, or run by a stored scan. */
export function isKnownProfile(profile: string) {
  return (
    REGISTERED_PROFILES.has(profile) ||
    db.scans.some((scan) => scan.profile === profile)
  );
}

/**
 * The repeatable `profile` query parameter as the backend reads it: null when absent (every
 * profile), else the names sorted and each named once.
 */
export function profilesOf(search: URLSearchParams): string[] | null {
  const names = search.getAll("profile");
  return names.length === 0 ? null : [...new Set(names)].sort();
}

/**
 * The newest scan with a result of each (snapshot, profile), ties on `created_at` broken by the
 * higher id as the backend's `ORDER BY created_at DESC, id DESC`; `all` keeps every such scan.
 * Repeated scans of one snapshot under one profile are never added up in the default scope;
 * `profiles` keeps those profiles' scans (null: every profile, each counted on its own; a scan
 * without a profile is only in "every profile", as the backend's `PROFILE IN (…)`).
 */
export function countedScans(
  scope: string,
  projectId: string | null,
  profiles: readonly string[] | null = null,
): Scan[] {
  const withResult = db.scans.filter(
    (scan) =>
      HAS_RESULT.has(scan.status) &&
      (!projectId || scan.project_id === projectId) &&
      (profiles === null ||
        (scan.profile !== null && profiles.includes(scan.profile))),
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
