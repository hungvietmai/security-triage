import type { operations } from "@/types/api-schema";
import type { Schemas } from "@/types/api";

export type ScanListItem = Schemas["ScanListItem"];
export type ScanListPage = Schemas["ScanListPage"];
export type ScanListCounts = Schemas["UnitCounts"];
export type ScanListVerdicts = Schemas["VerdictCounts"];
export type Overview = Schemas["Overview"];
export type ScanListQuery = NonNullable<
  operations["list_scans_api_v1_scans_get"]["parameters"]["query"]
>;
export type ScanSort = NonNullable<ScanListQuery["sort"]>;
export type OverviewScope = NonNullable<
  NonNullable<
    operations["get_overview_api_v1_overview_get"]["parameters"]["query"]
  >["scope"]
>;

export const SCANS_PAGE_SIZE = 20;
export const RECENT_SCANS_COUNT = 5;
export const SCAN_SORTS = {
  "-created_at": "Mới nhất trước",
  created_at: "Cũ nhất trước",
} as const satisfies Record<ScanSort, string>;

// Cross-scan totals count each (snapshot, profile) once, so the same code is not counted twice.
export const OVERVIEW_SCOPE_NOTE: Record<OverviewScope, string> = {
  latest:
    "Chỉ tính lượt quét mới nhất có kết quả của mỗi bản mã nguồn và chế độ quét.",
  all: "Tính mọi lượt quét có kết quả.",
};
