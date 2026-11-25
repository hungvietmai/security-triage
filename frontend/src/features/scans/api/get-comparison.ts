import { queryOptions, useQuery } from "@tanstack/react-query";
import type { ScanComparison } from "@/features/scans/types";
import { api } from "@/lib/api-client";
import type { QueryConfig } from "@/lib/react-query";

export function getComparison(
  scanId: string,
  baselineId: string,
  signal?: AbortSignal,
) {
  return api.get<ScanComparison>(
    `/scans/${encodeURIComponent(scanId)}/compare/${encodeURIComponent(baselineId)}`,
    { signal },
  );
}

export function getComparisonQueryOptions(scanId: string, baselineId: string) {
  return queryOptions({
    queryKey: ["scans", "detail", scanId, "compare", baselineId],
    queryFn: ({ signal }) => getComparison(scanId, baselineId, signal),
    // Two finished scans never change: the answer stays valid.
    staleTime: Infinity,
  });
}

export function useComparison({
  scanId,
  baselineId,
  queryConfig,
}: {
  scanId: string;
  baselineId: string;
  queryConfig?: QueryConfig<typeof getComparisonQueryOptions>;
}) {
  return useQuery({
    ...getComparisonQueryOptions(scanId, baselineId),
    ...queryConfig,
  });
}
