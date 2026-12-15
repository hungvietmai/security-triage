import { ArchiveIcon, FolderOpenIcon, Trash2Icon } from "lucide-react";
import type { ReactNode } from "react";
import { Button } from "@/components/ui/button";
import {
  STATE_LABELS,
  type LifecycleState,
} from "@/features/data-management/types";
import { cn } from "@/lib/utils";

const STATES: LifecycleState[] = ["active", "archived", "trashed"];

const ICONS: Record<LifecycleState, ReactNode> = {
  active: <FolderOpenIcon data-icon="inline-start" />,
  archived: <ArchiveIcon data-icon="inline-start" />,
  trashed: <Trash2Icon data-icon="inline-start" />,
};

/** "Đang dùng / Lưu trữ / Thùng rác": which records a list shows, as a segmented control. */
export function StateFilter({
  value,
  onChange,
  label = "Trạng thái dữ liệu",
}: {
  value: LifecycleState;
  onChange: (state: LifecycleState) => void;
  label?: string;
}) {
  return (
    <div
      role="group"
      aria-label={label}
      className="inline-flex w-fit flex-wrap gap-0.5 rounded-lg bg-muted p-0.5 ring-1 ring-border ring-inset"
    >
      {STATES.map((state) => {
        const pressed = value === state;
        return (
          <Button
            key={state}
            size="sm"
            variant="ghost"
            aria-pressed={pressed}
            className={cn(
              "text-muted-foreground hover:bg-card/60",
              pressed &&
                "bg-card text-foreground shadow-xs ring-1 ring-border hover:bg-card dark:bg-input/60",
            )}
            onClick={() => onChange(state)}
          >
            {ICONS[state]}
            {STATE_LABELS[state]}
          </Button>
        );
      })}
    </div>
  );
}
