import { ArchiveIcon, Trash2Icon } from "lucide-react";
import { LifecycleActions } from "@/features/data-management/components/lifecycle-actions";
import {
  KIND_LABELS,
  type DataAction,
  type DataItem,
  type LifecycleRead,
} from "@/features/data-management/types";
import { heldByText } from "@/features/data-management/utils/lifecycle";
import { cn } from "@/lib/utils";

/**
 * On the page of a record that is archived or in the trash: where it is, what that means and the
 * way back. Nothing for a record in use. A record in the trash has the critical tone; an archived
 * one a neutral panel (it is kept as it was).
 */
export function LifecycleBanner({
  item,
  lifecycle,
  onChoose,
}: {
  item: DataItem;
  lifecycle: LifecycleRead;
  onChoose: (action: DataAction, items: DataItem[]) => void;
}) {
  if (lifecycle.state === "active") return null;
  const kind = KIND_LABELS[item.kind];
  const held = heldByText(lifecycle);
  const trashed = lifecycle.state === "trashed";
  const Icon = trashed ? Trash2Icon : ArchiveIcon;
  return (
    <div
      role="alert"
      data-slot="alert"
      className={cn(
        "flex gap-3 rounded-xl p-4 text-sm ring-1 ring-inset",
        trashed ? "bg-critical/5 ring-critical/25" : "bg-muted/60 ring-border",
      )}
    >
      <span
        aria-hidden
        className={cn(
          "flex size-8 shrink-0 items-center justify-center rounded-lg",
          trashed
            ? "bg-critical/12 text-critical"
            : "bg-card text-muted-foreground ring-1 ring-border",
        )}
      >
        <Icon className="size-4" />
      </span>
      <div className="min-w-0 flex-1 space-y-1 pt-1">
        <div className="leading-snug font-medium">
          {trashed
            ? `${kind} này đang ở Thùng rác`
            : `${kind} này đang được lưu trữ`}
        </div>
        <p className="leading-relaxed text-muted-foreground">
          {held ? `${held} ` : ""}
          {trashed
            ? "Nó bị ẩn khỏi mọi danh sách và số liệu; không thể quét thêm hay ghi kết luận. Khôi phục để dùng lại, hoặc xóa vĩnh viễn."
            : "Nó bị ẩn khỏi danh sách và số liệu mặc định; dữ liệu được giữ nguyên. Bỏ lưu trữ để dùng lại."}
        </p>
        {!held && (
          <div className="pt-2">
            <LifecycleActions
              item={item}
              lifecycle={lifecycle}
              size="sm"
              onChoose={onChoose}
            />
          </div>
        )}
      </div>
    </div>
  );
}
