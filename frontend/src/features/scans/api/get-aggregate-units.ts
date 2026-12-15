import {
  keepPreviousData,
  queryOptions,
  useQuery,
} from "@tanstack/react-query";
import {
  AGGREGATE_UNITS_PAGE_SIZE,
  type AggregateUnitPage,
  type AggregateUnitsQuery,
} from "@/features/scans/types";
import { api } from "@/lib/api-client";
import type { QueryConfig } from "@/lib/react-query";

/** Units of many scans' results (`latest` scope by default), each with its scan and verdict. */
export function getAggregateUnits(
  params: AggregateUnitsQuery = {},
  signal?: AbortSignal,
) {
  return api.get<AggregateUnitPage>("/units", {
    params: {
      limit: params.limit ?? AGGREGATE_UNITS_PAGE_SIZE,
      offset: params.offset ?? 0,
      scope: params.scope ?? undefined,
      project_id: params.project_id ?? undefined,
      profile: params.profile ?? undefined,
      list: params.list ?? undefined,
      family: params.family ?? undefined,
      tier: params.tier ?? undefined,
      tool: params.tool ?? undefined,
      verdict: params.verdict ?? undefined,
      // The API rejects an empty search (min_length 1).
      q: params.q || undefined,
    },
    signal,
  });
}

// Cross-scan units have their own key: a review invalidates them without touching any scan query.
export function getAggregateUnitsQueryOptions(
  params: AggregateUnitsQuery = {},
) {
  return queryOptions({
    queryKey: ["units", "list", params],
    queryFn: ({ signal }) => getAggregateUnits(params, signal),
    placeholderData: keepPreviousData,
  });
}

export function useAggregateUnits({
  params,
  queryConfig,
}: {
  params?: AggregateUnitsQuery;
  queryConfig?: QueryConfig<typeof getAggregateUnitsQueryOptions>;
} = {}) {
  return useQuery({
    ...getAggregateUnitsQueryOptions(params),
    ...queryConfig,
  });
}
