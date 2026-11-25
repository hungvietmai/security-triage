import { queryOptions, useQuery } from "@tanstack/react-query";
import type { SarifLog } from "@/features/scans/types";
import { api } from "@/lib/api-client";
import type { QueryConfig } from "@/lib/react-query";

/** The scan's SARIF export: every original result, at the run and index the comparison names. */
export function getSarif(scanId: string, signal?: AbortSignal) {
  return api.get<SarifLog>(
    `/scans/${encodeURIComponent(scanId)}/report.sarif`,
    {
      signal,
    },
  );
}

export function getSarifQueryOptions(scanId: string) {
  return queryOptions({
    queryKey: ["scans", "detail", scanId, "sarif"],
    queryFn: ({ signal }) => getSarif(scanId, signal),
    staleTime: Infinity,
  });
}

export function useSarif({
  scanId,
  queryConfig,
}: {
  scanId: string;
  queryConfig?: QueryConfig<typeof getSarifQueryOptions>;
}) {
  return useQuery({ ...getSarifQueryOptions(scanId), ...queryConfig });
}
