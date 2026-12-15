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

export type ProfileTotals = Schemas["ProfileTotals"];

// Cross-scan totals take, in each configuration, the newest scan with a result of each snapshot:
// repeated scans of the same code under one configuration are never added up.
export const OVERVIEW_SCOPE_NOTE: Record<OverviewScope, string> = {
  latest:
    "Trong mỗi cấu hình, mỗi bản mã nguồn chỉ tính lượt quét mới nhất có kết quả; không cộng dồn các lần quét lặp lại.",
  all: "Cộng dồn mọi lượt quét có kết quả, kể cả các lần quét lặp lại cùng một bản mã nguồn: một vị trí có thể được đếm nhiều lần. Chỉ dùng để xem lại lịch sử, không phải số liệu thống kê.",
};
// What "every configuration" counts, wherever it is offered.
export const ALL_PROFILES_NOTE =
  "Mỗi cấu hình được tính riêng. Một bản mã nguồn quét bằng nhiều cấu hình được tính một lần cho mỗi cấu hình, nên cộng các cấu hình lại không ra số vị trí lỗi duy nhất. Cảnh báo của các cấu hình khác nhau không được hợp nhất, vì chưa có phương pháp ánh xạ đáng tin cậy giữa chúng.";
// The API's 404 detail for a configuration it neither registers nor finds in a stored scan
// (backend ScanProfileNotFound); a missing project answers 404 too, with another detail.
export const UNKNOWN_PROFILE_DETAIL = "Scan profile not found";
// Scans that never hold a result: counted as scans, never as results.
export const NOT_COUNTED_NOTE =
  "Lượt quét đang chờ, đang chạy, thất bại, bị gián đoạn hoặc đã hủy không có kết quả nên không được tính vào đơn vị cảnh báo.";
