import {
  KIND_LABELS,
  type DataAction,
  type LifecycleRead,
} from "@/features/data-management/types";

export interface ActionChoice {
  action: DataAction;
  /** Why the action cannot be taken; null when it can. */
  disabledReason: string | null;
}

/** The reason trash and permanent deletion are refused for protected data, or null. */
export function protectionReason(lifecycle: LifecycleRead): string | null {
  if (lifecycle.protection === "research")
    return "Dữ liệu nghiên cứu được bảo vệ: chỉ có thể lưu trữ, không thể chuyển vào Thùng rác hay xóa vĩnh viễn.";
  if (lifecycle.protection === "user")
    return "Dự án đang được bảo vệ: bỏ bảo vệ trước khi chuyển vào Thùng rác hay xóa vĩnh viễn.";
  return null;
}

/** "Nằm trong Dự án ở Thùng rác" when what holds the record is what puts it away. */
export function heldByText(lifecycle: LifecycleRead): string | null {
  if (!lifecycle.held_by) return null;
  const holder = KIND_LABELS[lifecycle.held_by];
  return lifecycle.state === "trashed"
    ? `Nằm trong ${holder.toLowerCase()} ở Thùng rác.`
    : `Nằm trong ${holder.toLowerCase()} đang được lưu trữ.`;
}

/**
 * The actions a record offers in its state. The API decides again (and says why it refuses);
 * this only keeps the interface from offering what cannot work.
 */
export function actionChoices(lifecycle: LifecycleRead): ActionChoice[] {
  const protectedBy = protectionReason(lifecycle);
  if (lifecycle.state === "trashed") {
    const parent =
      lifecycle.held_by !== null
        ? `${heldByText(lifecycle)} Khôi phục ${KIND_LABELS[lifecycle.held_by].toLowerCase()} trước.`
        : null;
    return [
      {
        action: "restore",
        disabledReason:
          parent ??
          (lifecycle.trashed_at === null ? "Mục này không ở Thùng rác." : null),
      },
      { action: "purge", disabledReason: protectedBy },
    ];
  }
  return [
    lifecycle.archived_at !== null
      ? { action: "unarchive", disabledReason: null }
      : { action: "archive", disabledReason: null },
    { action: "trash", disabledReason: protectedBy },
  ];
}

/** A project's own fields as the lifecycle record its snapshots and scans carry. */
export function projectLifecycle(project: {
  archived_at: string | null;
  trashed_at: string | null;
  protection: LifecycleRead["protection"];
  protection_reason: string | null;
}): LifecycleRead {
  return {
    state: project.trashed_at
      ? "trashed"
      : project.archived_at
        ? "archived"
        : "active",
    archived_at: project.archived_at,
    trashed_at: project.trashed_at,
    held_by: null,
    protection: project.protection,
    protection_reason: project.protection_reason,
  };
}
