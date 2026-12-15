import { useState } from "react";
import type { DataItem } from "@/features/data-management/types";

interface Selected extends DataItem {
  /** Under protection: trash and permanent deletion will refuse it. */
  protected: boolean;
}

/**
 * The records chosen in a list, kept by id across pages and refreshes (a record that leaves the
 * list after an action stays named in the dialog's results).
 */
export function useItemSelection() {
  const [selected, setSelected] = useState<Map<string, Selected>>(new Map());
  const ids: ReadonlySet<string> = new Set(selected.keys());
  return {
    ids,
    items: [...selected.values()].map(({ kind, id, label }) => ({
      kind,
      id,
      label,
    })),
    protectedCount: [...selected.values()].filter((item) => item.protected)
      .length,
    toggle(item: Selected, checked: boolean) {
      setSelected((previous) => {
        const next = new Map(previous);
        if (checked) next.set(item.id, item);
        else next.delete(item.id);
        return next;
      });
    },
    clear() {
      setSelected(new Map());
    },
  };
}
