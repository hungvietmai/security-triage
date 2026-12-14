import type { operations } from "@/types/api-schema";
import type { Schemas } from "@/types/api";

export type UnitReviewInput = Schemas["UnitReviewCreate"];
export type UnitReviewRecord = Schemas["UnitReviewRead"];
export type UnitReviewHistory = Schemas["UnitReviewHistory"];
export type ReviewSheet = Schemas["ScanReviewSheet"];
export type ReviewSheetItem = Schemas["ReviewSheetItem"];
export type AggregateUnit = Schemas["AggregateUnit"];
export type AggregateUnitPage = Schemas["AggregateUnitPage"];
export type AggregateUnitsQuery = NonNullable<
  operations["list_units_api_v1_units_get"]["parameters"]["query"]
>;
export type Verdict = UnitReviewRecord["verdict"];
export type VerdictFilter = NonNullable<AggregateUnitsQuery["verdict"]>;
/** The list a unit sits on, as counted on the scan page (review, reference, filtered, out of scope). */
export type UnitBucket = NonNullable<AggregateUnitsQuery["list"]>;

// A reviewer's verdict is a person's conclusion, stored apart from the analysis: no list, tier,
// filter, evidence state, report count or SARIF suppression ever reads it.
export const VERDICTS = {
  confirmed: "Lỗ hổng thật",
  false_positive: "Cảnh báo sai",
  uncertain: "Cần xem thêm",
} as const satisfies Record<Verdict, string>;
// Not "Chưa thẩm định": "Thẩm định" names the analysis step, never the reviewer's verdict.
export const VERDICT_UNREVIEWED = "Chưa có kết luận";
export const VERDICT_FILTERS = {
  ...VERDICTS,
  unreviewed: VERDICT_UNREVIEWED,
} as const satisfies Record<VerdictFilter, string>;
// "Thẩm định" already names the analysis step (CodeQL adjudication) in the units table and the unit
// sheet, so the reviewer's column and blocks carry their own name.
export const VERDICT_COLUMN = "Kết luận người rà";
export const VERDICT_DISCLAIMER =
  "Đây là kết luận của người rà, ghi riêng; nó không thay đổi kết quả phân tích (danh sách, mức ưu tiên, bằng chứng).";

// Mirrors backend review_schemas.py (NOTE_MAX, REVIEWER_MAX).
export const REVIEW_NOTE_MAX = 4000;
export const REVIEWER_MAX = 120;
/** The reviewer's name is remembered on this browser so it need not be typed for every verdict. */
export const REVIEWER_STORAGE_KEY = "security-triage:review-sheet:reviewer";

export const AGGREGATE_UNITS_PAGE_SIZE = 20;
// Mirrors backend SEARCH_MAX_LENGTH (core/filtering.py).
export const PATH_SEARCH_MAX = 100;

/** Filters of a cross-scan unit list; the page and the project are passed apart. */
export interface AggregateUnitsFilters {
  scope: NonNullable<AggregateUnitsQuery["scope"]>;
  list?: UnitBucket;
  family?: NonNullable<AggregateUnitsQuery["family"]>;
  tier?: NonNullable<AggregateUnitsQuery["tier"]>;
  tool?: NonNullable<AggregateUnitsQuery["tool"]>;
  verdict?: VerdictFilter;
  q?: string;
}
