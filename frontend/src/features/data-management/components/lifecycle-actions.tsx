import {
  ArchiveIcon,
  ArchiveRestoreIcon,
  RotateCcwIcon,
  Trash2Icon,
  XCircleIcon,
} from "lucide-react";
import type { ReactNode } from "react";
import { Button } from "@/components/ui/button";
import {
  ACTION_LABELS,
  type DataAction,
  type DataItem,
  type LifecycleRead,
} from "@/features/data-management/types";
import {
  actionChoices,
  heldByText,
} from "@/features/data-management/utils/lifecycle";

const ICONS: Record<DataAction, ReactNode> = {
  archive: <ArchiveIcon data-icon="inline-start" />,
  unarchive: <ArchiveRestoreIcon data-icon="inline-start" />,
  trash: <Trash2Icon data-icon="inline-start" />,
  restore: <RotateCcwIcon data-icon="inline-start" />,
  purge: <XCircleIcon data-icon="inline-start" />,
};

/**
 * The archive, trash, restore and permanent-deletion actions one record offers in its state.
 * Choosing one opens the page's impact dialog (`useImpactDialog`), which shows what it reaches
 * before anything changes; actions protected data refuses are disabled with the reason shown.
 */
export function LifecycleActions({
  item,
  lifecycle,
  size = "default",
  onChoose,
}: {
  item: DataItem;
  lifecycle: LifecycleRead;
  size?: "default" | "sm";
  onChoose: (action: DataAction, items: DataItem[]) => void;
}) {
  const choices = actionChoices(lifecycle);
  const reasons = [
    ...new Set(
      choices
        .map((choice) => choice.disabledReason)
        .filter((reason): reason is string => reason !== null),
    ),
  ];
  const held = heldByText(lifecycle);
  return (
    <div className="space-y-1">
      <div className="flex flex-wrap gap-2">
        {choices.map(({ action, disabledReason }) => (
          <Button
            key={action}
            size={size}
            variant={
              action === "purge"
                ? "destructive"
                : action === "trash"
                  ? "outline"
                  : "secondary"
            }
            // Rows repeat these buttons: the name says which record each one acts on.
            aria-label={`${ACTION_LABELS[action]}: ${item.label}`}
            disabled={disabledReason !== null}
            title={disabledReason ?? undefined}
            onClick={() => onChoose(action, [item])}
          >
            {ICONS[action]}
            {ACTION_LABELS[action]}
          </Button>
        ))}
      </div>
      {held && !reasons.length && (
        <p className="text-xs text-muted-foreground">{held}</p>
      )}
      {reasons.map((reason) => (
        <p key={reason} className="max-w-md text-xs text-muted-foreground">
          {reason}
        </p>
      ))}
    </div>
  );
}
