import { useState } from "react";
import { Button } from "@/components/ui/button";
import { ImpactDialog } from "@/features/data-management/components/impact-dialog";
import {
  ACTION_LABELS,
  type ActionResult,
  type DataAction,
  type DataItem,
} from "@/features/data-management/types";

/**
 * Actions over the selected records of a list. The impact dialog previews the whole selection;
 * records the API refuses (protected, or with a scan still running) are named with the reason and
 * left unchanged while the others are done.
 */
export function BulkActionsBar({
  items,
  actions,
  protectedCount = 0,
  onClear,
  onDone,
}: {
  items: DataItem[];
  actions: DataAction[];
  /** Selected records under protection: trash and deletion will refuse them. */
  protectedCount?: number;
  onClear: () => void;
  onDone?: (result: ActionResult) => void;
}) {
  const [action, setAction] = useState<DataAction>(actions[0] ?? "archive");
  const [open, setOpen] = useState(false);
  // The selection is cleared once the dialog that shows the results closes.
  const [changed, setChanged] = useState(false);
  if (items.length === 0 && !open) return null;
  return (
    <section
      aria-label="Thao tác với các mục đã chọn"
      className="flex flex-wrap items-center gap-2 rounded-lg border bg-muted/40 p-2"
    >
      <span className="text-sm font-medium" role="status">
        Đã chọn {items.length} mục
      </span>
      {actions.map((choice) => (
        <Button
          key={choice}
          size="sm"
          variant={choice === "purge" ? "destructive" : "outline"}
          onClick={() => {
            setAction(choice);
            setOpen(true);
          }}
        >
          {ACTION_LABELS[choice]}
        </Button>
      ))}
      <Button size="sm" variant="ghost" onClick={onClear}>
        Bỏ chọn
      </Button>
      {protectedCount > 0 && (
        <p className="w-full text-xs text-muted-foreground">
          {protectedCount} mục được bảo vệ: chỉ lưu trữ được, sẽ bị từ chối khi
          chuyển vào Thùng rác hay xóa vĩnh viễn.
        </p>
      )}
      <ImpactDialog
        action={action}
        items={items}
        open={open}
        onOpenChange={(next) => {
          setOpen(next);
          if (!next && changed) {
            setChanged(false);
            onClear();
          }
        }}
        onDone={(result) => {
          if (result.done > 0) setChanged(true);
          onDone?.(result);
        }}
      />
    </section>
  );
}
