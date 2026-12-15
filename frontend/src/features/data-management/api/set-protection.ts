import { useMutation, useQueryClient } from "@tanstack/react-query";
import type { ProtectionUpdate } from "@/features/data-management/types";
import { api } from "@/lib/api-client";
import type { MutationConfig } from "@/lib/react-query";
import type { Schemas } from "@/types/api";

export interface SetProtectionInput extends Omit<
  ProtectionUpdate,
  "confirm_removal"
> {
  projectId: string;
  /** Only for removing a user protection, once the user confirmed it. */
  confirm_removal?: boolean;
}

/**
 * Protect a project (`user`) or remove a user protection, which the API accepts only with
 * `confirm_removal` (the dialog that asked sets it); research protection is fixed.
 */
export function setProtection({
  projectId,
  protection,
  reason,
  confirm_removal,
}: SetProtectionInput): Promise<Schemas["ProjectRead"]> {
  return api.put<Schemas["ProjectRead"]>(
    `/projects/${encodeURIComponent(projectId)}/protection`,
    {
      protection,
      reason: reason?.trim() || null,
      confirm_removal: protection === null && confirm_removal === true,
    },
  );
}

export function useSetProtection({
  mutationConfig,
}: { mutationConfig?: MutationConfig<typeof setProtection> } = {}) {
  const queryClient = useQueryClient();
  const { onSuccess, ...restConfig } = mutationConfig ?? {};
  return useMutation({
    ...restConfig,
    mutationFn: setProtection,
    onSuccess: async (project, ...args) => {
      await Promise.all(
        [["projects"], ["scans"], ["snapshots"]].map((queryKey) =>
          queryClient.invalidateQueries({ queryKey }),
        ),
      );
      await onSuccess?.(project, ...args);
    },
  });
}
