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
  /** One configuration; omitted: every configuration, each counted on its own (`by_profile`). */
  profile?: string;
}

export function getOverview(
  { scope, projectId, profile }: GetOverviewParams = {},
  signal?: AbortSignal,
) {
  return api.get<Overview>("/overview", {
    params: { scope, project_id: projectId, profile },
    signal,
  });
}

export function getOverviewQueryOptions(params: GetOverviewParams = {}) {
  return queryOptions({
    queryKey: ["overview", params],
    queryFn: ({ signal }) => getOverview(params, signal),
    // A queued or running scan of any configuration changes the totals (and the per-configuration
    // breakdown) when it ends; poll only until then.
    refetchInterval: (query) => {
      const profiles = query.state.data?.by_profile ?? [];
      return profiles.some(({ scans }) => scans.queued + scans.running > 0)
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
