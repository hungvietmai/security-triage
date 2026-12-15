import {
  ArchiveIcon,
  ArchiveRestoreIcon,
  LockIcon,
  RotateCcwIcon,
  Trash2Icon,
  XCircleIcon,
  XIcon,
} from "lucide-react";
import { useState, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { ImpactDialog } from "@/features/data-management/components/impact-dialog";
import {
  ACTION_LABELS,
  type ActionResult,
  type DataAction,
  type DataItem,
} from "@/features/data-management/types";

const ICONS: Record<DataAction, ReactNode> = {
  archive: <ArchiveIcon data-icon="inline-start" />,
  unarchive: <ArchiveRestoreIcon data-icon="inline-start" />,
  trash: <Trash2Icon data-icon="inline-start" />,
  restore: <RotateCcwIcon data-icon="inline-start" />,
  purge: <XCircleIcon data-icon="inline-start" />,
};

// Reversible actions are plain; moving to the trash is marked; permanent deletion is the only
// solid red button.
const VARIANTS: Record<DataAction, "outline" | "destructive"> = {
  archive: "outline",
  unarchive: "outline",
  restore: "outline",
  trash: "destructive",
  purge: "destructive",
};

/**
 * Actions over the selected records of a list. The impact dialog previews the whole selection;
 * records the API refuses (protected, or with a scan still running) are named with the reason and
 * left unchanged while the others are done. It stays under the header while the list scrolls.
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
      className="sticky top-16 z-[5] flex flex-wrap items-center gap-2 rounded-xl bg-accent px-3 py-2 shadow-sm ring-1 ring-primary/25 sm:px-4"
    >
      <span
        className="inline-flex h-7 items-center rounded-md bg-card px-2.5 text-sm font-medium tabular-nums shadow-xs ring-1 ring-border"
        role="status"
      >
        Đã chọn {items.length} mục
      </span>
      <div className="flex flex-wrap items-center gap-2 sm:ml-1">
        {actions.map((choice) => (
          <Button
            key={choice}
            size="sm"
            variant={VARIANTS[choice]}
            className={
              choice === "purge"
                ? "bg-destructive text-white hover:bg-destructive/90 dark:bg-destructive/80 dark:hover:bg-destructive/70"
                : undefined
            }
            onClick={() => {
              setAction(choice);
              setOpen(true);
            }}
          >
            {ICONS[choice]}
            {ACTION_LABELS[choice]}
          </Button>
        ))}
      </div>
      <Button size="sm" variant="ghost" className="ml-auto" onClick={onClear}>
        <XIcon data-icon="inline-start" />
        Bỏ chọn
      </Button>
      {protectedCount > 0 && (
        <p className="flex w-full items-center gap-1.5 text-xs text-muted-foreground">
          <LockIcon aria-hidden className="size-3 shrink-0 text-primary" />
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
