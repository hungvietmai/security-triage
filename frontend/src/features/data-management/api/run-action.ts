import { useMutation, useQueryClient } from "@tanstack/react-query";
import type {
  ActionResult,
  DataAction,
  ItemRef,
} from "@/features/data-management/types";
import { api } from "@/lib/api-client";
import type { MutationConfig } from "@/lib/react-query";

export interface RunActionInput {
  action: DataAction;
  items: ItemRef[];
  /** For `purge`: the preview's confirmation text, as typed. */
  confirmation?: string;
}

/**
 * A permanent deletion of many records removes their rows in one transaction before it answers;
 * Nginx gives `/api/v1/data/` as long (frontend/nginx.conf).
 */
export const DATA_ACTION_TIMEOUT_MS = 300_000;

export function runAction({
  action,
  items,
  confirmation,
}: RunActionInput): Promise<ActionResult> {
  return api.post<ActionResult>(
    "/data/actions",
    {
      action,
      items: items.map(({ kind, id }) => ({ kind, id })),
      confirmation: confirmation?.trim() || null,
    },
    { timeoutMs: DATA_ACTION_TIMEOUT_MS },
  );
}

/** Every list and count that shows records by state: they all change with an action. */
export const AFFECTED_QUERIES = [
  ["projects"],
  ["scans"],
  ["snapshots"],
  ["overview"],
  ["units"],
  ["data"],
] as const;

export function useRunAction({
  mutationConfig,
}: { mutationConfig?: MutationConfig<typeof runAction> } = {}) {
  const queryClient = useQueryClient();
  const { onSuccess, ...restConfig } = mutationConfig ?? {};
  return useMutation({
    ...restConfig,
    mutationFn: runAction,
    onSuccess: async (result, ...args) => {
      await Promise.all(
        AFFECTED_QUERIES.map((queryKey) =>
          queryClient.invalidateQueries({ queryKey }),
        ),
      );
      await onSuccess?.(result, ...args);
    },
  });
}
