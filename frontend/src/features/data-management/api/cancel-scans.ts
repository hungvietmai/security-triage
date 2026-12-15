import { useMutation, useQueryClient } from "@tanstack/react-query";
import { AFFECTED_QUERIES } from "@/features/data-management/api/run-action";
import { api, isApiError } from "@/lib/api-client";
import type { MutationConfig } from "@/lib/react-query";

/**
 * Cancel the queued or running scans that keep a record from the trash or from deletion
 * (`POST /scans/{id}/cancel`). A scan that ended meanwhile answers 409: it no longer blocks, so
 * it is not an error here. Returns how many were cancelled now.
 */
export async function cancelScans({
  scanIds,
}: {
  scanIds: string[];
}): Promise<number> {
  let cancelled = 0;
  for (const scanId of scanIds) {
    try {
      await api.post(`/scans/${encodeURIComponent(scanId)}/cancel`);
      cancelled += 1;
    } catch (error) {
      if (!isApiError(error, 409)) throw error;
    }
  }
  return cancelled;
}

export function useCancelScans({
  mutationConfig,
}: { mutationConfig?: MutationConfig<typeof cancelScans> } = {}) {
  const queryClient = useQueryClient();
  const { onSuccess, ...restConfig } = mutationConfig ?? {};
  return useMutation({
    ...restConfig,
    mutationFn: cancelScans,
    onSuccess: async (count, ...args) => {
      // The preview (under ["data"]) is asked again, and the scan lists show the new state.
      await Promise.all(
        AFFECTED_QUERIES.map((queryKey) =>
          queryClient.invalidateQueries({ queryKey }),
        ),
      );
      await onSuccess?.(count, ...args);
    },
  });
}
