import {
  ArchiveIcon,
  ArchiveRestoreIcon,
  InfoIcon,
  RotateCcwIcon,
  Trash2Icon,
  XCircleIcon,
} from "lucide-react";
import type { ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { PurgeButton } from "@/features/data-management/components/purge-button";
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
 * Reversible actions are plain buttons, the trash is marked red, permanent deletion is solid red.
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
    <div className="space-y-2">
      <div className="flex flex-wrap gap-2">
        {choices.map(({ action, disabledReason }) => {
          const props = {
            size,
            // Rows repeat these buttons: the name says which record each one acts on.
            "aria-label": `${ACTION_LABELS[action]}: ${item.label}`,
            disabled: disabledReason !== null,
            title: disabledReason ?? undefined,
            onClick: () => onChoose(action, [item]),
            children: (
              <>
                {ICONS[action]}
                {ACTION_LABELS[action]}
              </>
            ),
          };
          return action === "purge" ? (
            <PurgeButton key={action} {...props} />
          ) : (
            <Button
              key={action}
              variant={action === "trash" ? "destructive" : "outline"}
              {...props}
            />
          );
        })}
      </div>
      {held && !reasons.length && (
        <p className="text-xs text-muted-foreground">{held}</p>
      )}
      {reasons.map((reason) => (
        <p
          key={reason}
          className="flex max-w-md gap-1.5 text-xs leading-relaxed text-muted-foreground"
        >
          <InfoIcon aria-hidden className="mt-0.5 size-3 shrink-0" />
          {reason}
        </p>
      ))}
    </div>
  );
}
