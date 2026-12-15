import type { Schemas } from "@/types/api";

export type Impact = Schemas["Impact"];
export type ImpactCounts = Schemas["ImpactCounts"];
export type ItemImpact = Schemas["ItemImpact"];
export type ActionResult = Schemas["ActionResult"];
export type ItemResult = Schemas["ItemResult"];
export type ItemRef = Schemas["ItemRef"];
export type LifecycleRead = Schemas["LifecycleRead"];
export type TrashItem = Schemas["TrashItem"];
export type TrashPage = Schemas["TrashPage"];
export type ProtectionUpdate = Schemas["ProtectionUpdate"];

export type DataAction = Schemas["ActionRequest"]["action"];
export type DataKind = ItemRef["kind"];
export type LifecycleState = LifecycleRead["state"];
export type Protection = NonNullable<LifecycleRead["protection"]>;

/** One record an action is asked for, with the name the dialog shows before the preview loads. */
export interface DataItem extends ItemRef {
  label: string;
}

export const ACTION_LABELS: Record<DataAction, string> = {
  archive: "Lưu trữ",
  unarchive: "Bỏ lưu trữ",
  trash: "Chuyển vào Thùng rác",
  restore: "Khôi phục",
  purge: "Xóa vĩnh viễn",
};

/** What each action does, in one sentence for the dialog. */
export const ACTION_DESCRIPTIONS: Record<DataAction, string> = {
  archive:
    "Mục lưu trữ được giữ nguyên nhưng không hiện trong danh sách và số liệu mặc định; bỏ lưu trữ bất cứ lúc nào.",
  unarchive: "Mục trở lại danh sách và số liệu mặc định.",
  trash:
    "Mục trong Thùng rác bị ẩn khỏi mọi danh sách và số liệu, nhưng chưa bị xóa: khôi phục được từ trang Thùng rác.",
  restore:
    "Mục trở lại như trước, cùng những gì đã chuyển vào Thùng rác cùng lúc với nó; mục bên trong đã bị chuyển vào Thùng rác riêng từ trước thì chọn khôi phục cùng lúc.",
  purge: "Xóa vĩnh viễn khỏi cơ sở dữ liệu và kho lưu trữ. Không thể hoàn tác.",
};

export const STATE_LABELS: Record<LifecycleState, string> = {
  active: "Đang dùng",
  archived: "Lưu trữ",
  trashed: "Thùng rác",
};

export const PROTECTION_LABELS: Record<Protection, string> = {
  research: "Dữ liệu nghiên cứu",
  user: "Được bảo vệ",
};

export const KIND_LABELS: Record<DataKind, string> = {
  project: "Dự án",
  snapshot: "Bản mã nguồn",
  scan: "Lượt quét",
};

/** The API path segment of each kind (`/data/{collection}/{id}/...`). */
export const COLLECTIONS: Record<DataKind, string> = {
  project: "projects",
  snapshot: "snapshots",
  scan: "scans",
};

export const OUTCOME_LABELS: Record<ItemResult["outcome"], string> = {
  done: "Đã thực hiện",
  unchanged: "Không đổi",
  refused: "Không thực hiện được",
  not_found: "Không tìm thấy",
};

export const TRASH_PAGE_SIZE = 20;

/** Scan states as the scan pages name them. */
export const SCAN_STATE_LABELS: Record<
  keyof ImpactCounts["scans_by_status"],
  string
> = {
  queued: "Đang chờ",
  running: "Đang quét",
  completed: "Hoàn tất",
  partial: "Hoàn tất một phần",
  failed: "Thất bại",
  interrupted: "Bị gián đoạn",
  cancelled: "Đã hủy",
};
