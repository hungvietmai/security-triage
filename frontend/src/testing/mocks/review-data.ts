import type { Schemas } from "@/types/api";

type Verdict = Schemas["UnitReviewRead"]["verdict"];

/** A stored verdict, as the backend's `unit_reviews` row: keyed by scan and unit key. */
export interface StoredReview {
  id: string;
  scan_id: string;
  unit_key: string;
  verdict: Verdict;
  note: string | null;
  reviewer: string | null;
  created_at: string;
}

/**
 * Review-sheet state served by the MSW handlers: verdicts are only ever appended, and the newest
 * of a (scan, unit key) is its current one. The shared `resetDb` calls `resetReviewDb`.
 */
export const reviewDb = {
  reviews: [] as StoredReview[],
  /** Path and query of every GET /units request, so a test can assert the filters sent. */
  unitRequests: [] as string[],
  /** Scan IDs of every GET /scans/{id}/reviews request, so a test can count them. */
  sheetRequests: [] as string[],
};

let sequence = 0;
// A fixed clock, one minute per verdict, so "newest" never depends on the test machine.
const START = Date.parse("2026-12-01T08:00:00Z");

export function resetReviewDb() {
  sequence = 0;
  reviewDb.reviews = [];
  reviewDb.unitRequests = [];
  reviewDb.sheetRequests = [];
}

/** Append a verdict (seeded by a test or posted through the API) and return it. */
export function addReview(
  review: Pick<StoredReview, "scan_id" | "unit_key" | "verdict"> &
    Partial<Pick<StoredReview, "note" | "reviewer">>,
): StoredReview {
  sequence += 1;
  const stored: StoredReview = {
    id: `50000000-0000-4000-8000-${String(sequence).padStart(12, "0")}`,
    note: null,
    reviewer: null,
    created_at: new Date(START + sequence * 60_000).toISOString(),
    ...review,
  };
  reviewDb.reviews.push(stored);
  return stored;
}

/** Every verdict of one unit of a scan, newest first. */
export function reviewsOf(scanId: string, unitKey: string): StoredReview[] {
  return reviewDb.reviews
    .filter(
      (review) => review.scan_id === scanId && review.unit_key === unitKey,
    )
    .sort(
      (a, b) =>
        b.created_at.localeCompare(a.created_at) || b.id.localeCompare(a.id),
    );
}
