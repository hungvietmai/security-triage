import { queryOptions, useQuery } from "@tanstack/react-query";
import type {
  DataAction,
  Impact,
  ItemRef,
} from "@/features/data-management/types";
import { api } from "@/lib/api-client";
import type { QueryConfig } from "@/lib/react-query";

/** What an action would do to the selection; the API changes nothing for a preview. */
export function previewImpact(
  action: DataAction,
  items: ItemRef[],
  signal?: AbortSignal,
): Promise<Impact> {
  return api.post<Impact>(
    "/data/impact",
    { action, items: items.map(({ kind, id }) => ({ kind, id })) },
    { signal },
  );
}

export function previewImpactQueryOptions(
  action: DataAction,
  items: ItemRef[],
) {
  const refs = items.map(({ kind, id }) => ({ kind, id }));
  return queryOptions({
    queryKey: ["data", "impact", action, refs],
    queryFn: ({ signal }) => previewImpact(action, refs, signal),
    // A preview must show the state as it is now, not a cached one.
    staleTime: 0,
    gcTime: 0,
  });
}

export function useImpact({
  action,
  items,
  queryConfig,
}: {
  action: DataAction;
  items: ItemRef[];
  queryConfig?: QueryConfig<typeof previewImpactQueryOptions>;
}) {
  return useQuery({
    ...previewImpactQueryOptions(action, items),
    ...queryConfig,
  });
}
