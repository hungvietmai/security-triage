import { useMutation, useQueryClient } from "@tanstack/react-query";
import type { SnapshotUploaded } from "@/features/scans/types";
import { apiUpload } from "@/lib/api-client";
import type { MutationConfig } from "@/lib/react-query";

export interface UploadSnapshotInput {
  projectId: string;
  archive: Blob;
  /** The archive's file name (a ZIP the user picked, or `<folder>.zip`). */
  filename: string;
  /** The folder name when the browser packed a folder. */
  name?: string;
  onProgress?: (fraction: number) => void;
  /** Cancels the upload (the dialog's "Hủy" or Escape); the promise then rejects with its reason. */
  signal?: AbortSignal;
}

export function uploadSnapshot({
  projectId,
  archive,
  filename,
  name,
  onProgress,
  signal,
}: UploadSnapshotInput): Promise<SnapshotUploaded> {
  const body = new FormData();
  body.append("file", archive, filename);
  if (name) body.append("name", name);
  return apiUpload<SnapshotUploaded>(
    `/projects/${encodeURIComponent(projectId)}/snapshots`,
    body,
    { onProgress, signal },
  );
}

export function useUploadSnapshot({
  mutationConfig,
}: { mutationConfig?: MutationConfig<typeof uploadSnapshot> } = {}) {
  const queryClient = useQueryClient();
  const { onSuccess, ...restConfig } = mutationConfig ?? {};
  return useMutation({
    ...restConfig,
    mutationFn: uploadSnapshot,
    onSuccess: async (result, variables, ...rest) => {
      await Promise.all([
        queryClient.invalidateQueries({
          queryKey: ["snapshots", "list", variables.projectId],
        }),
        queryClient.invalidateQueries({ queryKey: ["scans", "list"] }),
        queryClient.invalidateQueries({ queryKey: ["overview"] }),
      ]);
      await onSuccess?.(result, variables, ...rest);
    },
  });
}
