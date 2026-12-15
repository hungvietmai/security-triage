import { SectionCard } from "@/components/common/section-card";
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
  const actions = lifecycle.state === "active";
  // A project in the trash without protection has nothing to set here (ProtectionControl draws
  // nothing): its actions are in the page's banner.
  const protection =
    item.kind === "project" &&
    (lifecycle.state !== "trashed" || lifecycle.protection !== null);
  return (
    <SectionCard
      title="Quản lý dữ liệu"
      description="Lưu trữ ẩn mục khỏi danh sách và số liệu mặc định; Thùng rác ẩn nó ở mọi nơi nhưng vẫn khôi phục được. Không có thao tác xóa từng cảnh báo: kết luận đúng hay sai ghi ở phiếu thẩm định."
      bodyClassName="space-y-4"
    >
      {actions && (
        <LifecycleActions
          item={item}
          lifecycle={lifecycle}
          size="sm"
          onChoose={onChoose}
        />
      )}
      {!actions && !protection && (
        <p className="text-sm text-muted-foreground">
          Khôi phục hoặc xóa vĩnh viễn từ thông báo ở đầu trang.
        </p>
      )}
      {protection && (
        <div className={actions ? "border-t pt-4" : undefined}>
          <ProtectionControl
            projectId={item.id}
            projectName={item.label}
            lifecycle={lifecycle}
          />
        </div>
      )}
    </SectionCard>
  );
}
