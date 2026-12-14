import { queryOptions, useQuery } from "@tanstack/react-query";
import {
  SCAN_POLL_INTERVAL,
  type Overview,
  type OverviewScope,
} from "@/features/scans/types";
import { api } from "@/lib/api-client";
import type { QueryConfig } from "@/lib/react-query";

export interface GetOverviewParams {
  scope?: OverviewScope;
  projectId?: string;
}

export function getOverview(
  { scope, projectId }: GetOverviewParams = {},
  signal?: AbortSignal,
) {
  return api.get<Overview>("/overview", {
    params: { scope, project_id: projectId },
    signal,
  });
}

export function getOverviewQueryOptions(params: GetOverviewParams = {}) {
  return queryOptions({
    queryKey: ["overview", params],
    queryFn: ({ signal }) => getOverview(params, signal),
    // A queued or running scan changes the totals when it ends; poll only until then.
    refetchInterval: (query) => {
      const scans = query.state.data?.scans;
      return scans && scans.queued + scans.running > 0
        ? SCAN_POLL_INTERVAL
        : false;
    },
  });
}

export function useOverview({
  queryConfig,
  ...params
}: GetOverviewParams & {
  queryConfig?: QueryConfig<typeof getOverviewQueryOptions>;
} = {}) {
  return useQuery({ ...getOverviewQueryOptions(params), ...queryConfig });
}
