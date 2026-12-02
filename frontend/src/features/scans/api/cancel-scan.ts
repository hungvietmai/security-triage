import { useMutation, useQueryClient } from "@tanstack/react-query";
import type { Scan } from "@/features/scans/types";
import { api } from "@/lib/api-client";
import type { MutationConfig } from "@/lib/react-query";

export function cancelScan({ scanId }: { scanId: string }): Promise<Scan> {
  return api.post<Scan>(`/scans/${encodeURIComponent(scanId)}/cancel`);
}

export function useCancelScan({
  mutationConfig,
}: { mutationConfig?: MutationConfig<typeof cancelScan> } = {}) {
  const queryClient = useQueryClient();
  const { onSuccess, ...restConfig } = mutationConfig ?? {};
  return useMutation({
    ...restConfig,
    mutationFn: cancelScan,
    onSuccess: async (scan, ...args) => {
      queryClient.setQueryData(["scans", "detail", scan.id], scan);
      await onSuccess?.(scan, ...args);
    },
  });
}
