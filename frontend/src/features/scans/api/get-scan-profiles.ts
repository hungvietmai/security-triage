import { queryOptions, useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api-client";
import type { QueryConfig } from "@/lib/react-query";

export function getScanProfiles(projectId?: string, signal?: AbortSignal) {
  return api.get<string[]>("/scan-profiles", {
    params: { project_id: projectId },
    signal,
  });
}

export function getScanProfilesQueryOptions(projectId?: string) {
  return queryOptions({
    queryKey: ["scans", "profiles", { projectId }],
    queryFn: ({ signal }) => getScanProfiles(projectId, signal),
  });
}

export function useScanProfiles({
  projectId,
  queryConfig,
}: {
  projectId?: string;
  queryConfig?: QueryConfig<typeof getScanProfilesQueryOptions>;
} = {}) {
  return useQuery({
    ...getScanProfilesQueryOptions(projectId),
    ...queryConfig,
  });
}
