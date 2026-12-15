import { ArchiveIcon, Trash2Icon } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { LifecycleActions } from "@/features/data-management/components/lifecycle-actions";
import {
  KIND_LABELS,
  type DataAction,
  type DataItem,
  type LifecycleRead,
} from "@/features/data-management/types";
import { heldByText } from "@/features/data-management/utils/lifecycle";

/**
 * On the page of a record that is archived or in the trash: where it is, what that means and the
 * way back. Nothing for a record in use.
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
  return (
    <Alert variant={trashed ? "destructive" : "default"}>
      {trashed ? <Trash2Icon /> : <ArchiveIcon />}
      <AlertTitle>
        {trashed
          ? `${kind} này đang ở Thùng rác`
          : `${kind} này đang được lưu trữ`}
      </AlertTitle>
      <AlertDescription className="space-y-2">
        <p>
          {held ? `${held} ` : ""}
          {trashed
            ? "Nó bị ẩn khỏi mọi danh sách và số liệu; không thể quét thêm hay ghi kết luận. Khôi phục để dùng lại, hoặc xóa vĩnh viễn."
            : "Nó bị ẩn khỏi danh sách và số liệu mặc định; dữ liệu được giữ nguyên. Bỏ lưu trữ để dùng lại."}
        </p>
        {!held && (
          <LifecycleActions
            item={item}
            lifecycle={lifecycle}
            size="sm"
            onChoose={onChoose}
          />
        )}
      </AlertDescription>
    </Alert>
  );
}
