import { useState } from "react";
import { ImpactDialog } from "@/features/data-management/components/impact-dialog";
import type {
  ActionResult,
  DataAction,
  DataItem,
} from "@/features/data-management/types";

/**
 * One impact dialog for a page, rendered where the page puts `dialog`. Buttons that open it may
 * disappear once the action is done (a record moved to the trash leaves its list, a banner goes
 * when a project is restored): the dialog stays to show the results.
 */
export function useImpactDialog(
  onDone?: (action: DataAction, result: ActionResult) => void,
) {
  const [request, setRequest] = useState<{
    action: DataAction;
    items: DataItem[];
  }>({ action: "archive", items: [] });
  const [open, setOpen] = useState(false);
  return {
    open(action: DataAction, items: DataItem[]) {
      setRequest({ action, items });
      setOpen(true);
    },
    dialog: (
      <ImpactDialog
        action={request.action}
        items={request.items}
        open={open}
        onOpenChange={setOpen}
        onDone={(result) => onDone?.(request.action, result)}
      />
    ),
  };
}
