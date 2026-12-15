import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { LifecycleActions } from "@/features/data-management/components/lifecycle-actions";
import { ProtectionControl } from "@/features/data-management/components/protection-control";
import type {
  DataAction,
  DataItem,
  LifecycleRead,
} from "@/features/data-management/types";

/**
 * Archive, trash and (for a project) protection of the record a page shows. A record put away
 * gets its actions from the page's banner instead.
 */
export function ManageDataCard({
  item,
  lifecycle,
  onChoose,
}: {
  item: DataItem;
  lifecycle: LifecycleRead;
  onChoose: (action: DataAction, items: DataItem[]) => void;
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Quản lý dữ liệu</CardTitle>
        <CardDescription>
          Lưu trữ ẩn mục khỏi danh sách và số liệu mặc định; Thùng rác ẩn nó ở
          mọi nơi nhưng vẫn khôi phục được. Không có thao tác xóa từng cảnh báo:
          kết luận đúng hay sai ghi ở phiếu thẩm định.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {lifecycle.state === "active" && (
          <LifecycleActions
            item={item}
            lifecycle={lifecycle}
            size="sm"
            onChoose={onChoose}
          />
        )}
        {item.kind === "project" && (
          <ProtectionControl
            projectId={item.id}
            projectName={item.label}
            lifecycle={lifecycle}
          />
        )}
      </CardContent>
    </Card>
  );
}
