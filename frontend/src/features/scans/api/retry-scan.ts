import { useMutation, useQueryClient } from "@tanstack/react-query";
import type { ScanAccepted } from "@/features/scans/types";
import { api } from "@/lib/api-client";
import type { MutationConfig } from "@/lib/react-query";

/** A new scan of the same snapshot and profile; repeating it returns the same new scan. */
export function retryScan({
  scanId,
}: {
  scanId: string;
}): Promise<ScanAccepted> {
  return api.post<ScanAccepted>(`/scans/${encodeURIComponent(scanId)}/retry`);
}

export function useRetryScan({
  mutationConfig,
}: { mutationConfig?: MutationConfig<typeof retryScan> } = {}) {
  const queryClient = useQueryClient();
  const { onSuccess, ...restConfig } = mutationConfig ?? {};
  return useMutation({
    ...restConfig,
    mutationFn: retryScan,
    onSuccess: async (accepted, variables, ...args) => {
      // The scan now names the scan that repeats it.
      await queryClient.invalidateQueries({
        queryKey: ["scans", "detail", variables.scanId],
      });
      await onSuccess?.(accepted, variables, ...args);
    },
  });
}
