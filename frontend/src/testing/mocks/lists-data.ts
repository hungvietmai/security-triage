import type { Schemas } from "@/types/api";

type Counts = Schemas["UnitCounts"];
type Verdicts = Schemas["VerdictCounts"];

/**
 * What the list endpoints know beyond a ScanRead: per scan, the stored result counts, the
 * reviewer verdicts, the retry link and the snapshot's upload name. Absent means derive it from the
 * scan (counts from its disposition counts) or leave it empty. Tests that seed it rely on the
 * shared `resetDb`, which calls `resetListsDb`.
 */
export const listsDb = {
  counts: {} as Record<string, Counts>,
  verdicts: {} as Record<string, Verdicts>,
  retryOf: {} as Record<string, string>,
  uploadNames: {} as Record<string, string>,
  /** Full URL (path and query) of every list request, so a test can assert the filters sent. */
  requests: [] as string[],
  /** The same for `/overview`, kept apart so the scan-list assertions read only list requests. */
  overviewRequests: [] as string[],
};

export function resetListsDb() {
  listsDb.counts = {};
  listsDb.verdicts = {};
  listsDb.retryOf = {};
  listsDb.uploadNames = {};
  listsDb.requests = [];
  listsDb.overviewRequests = [];
}

export const NO_VERDICTS: Verdicts = {
  reviewed: 0,
  reviewed_on_review_list: 0,
  confirmed: 0,
  false_positive: 0,
  uncertain: 0,
};
