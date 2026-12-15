import {
  keepPreviousData,
  queryOptions,
  useQuery,
} from "@tanstack/react-query";
import type { SnapshotPage } from "@/features/scans/types";
import { api } from "@/lib/api-client";
import type { QueryConfig } from "@/lib/react-query";

export const SNAPSHOTS_PAGE_SIZE = 20;

interface GetSnapshotsParams {
  projectId: string;
  /** 1-based. */
  page?: number;
  pageSize?: number;
  /** Also list archived snapshots (hidden by default; the trash never is). */
  includeArchived?: boolean;
}

export function getSnapshots(
  {
    projectId,
    page = 1,
    pageSize = SNAPSHOTS_PAGE_SIZE,
    includeArchived,
  }: GetSnapshotsParams,
  signal?: AbortSignal,
) {
  return api.get<SnapshotPage>(
    `/projects/${encodeURIComponent(projectId)}/snapshots`,
    {
      params: {
        limit: pageSize,
        offset: (page - 1) * pageSize,
        include_archived: includeArchived || undefined,
      },
      signal,
    },
  );
}

export function getSnapshotsQueryOptions({
  projectId,
  page = 1,
  pageSize = SNAPSHOTS_PAGE_SIZE,
  includeArchived,
}: GetSnapshotsParams) {
  return queryOptions({
    queryKey: [
      "snapshots",
      "list",
      projectId,
      { page, pageSize, ...(includeArchived && { includeArchived }) },
    ],
    queryFn: ({ signal }) =>
      getSnapshots({ projectId, page, pageSize, includeArchived }, signal),
    placeholderData: keepPreviousData,
  });
}

export function useSnapshots({
  queryConfig,
  ...params
}: GetSnapshotsParams & {
  queryConfig?: QueryConfig<typeof getSnapshotsQueryOptions>;
}) {
  return useQuery({ ...getSnapshotsQueryOptions(params), ...queryConfig });
}
