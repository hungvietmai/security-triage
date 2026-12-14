import { queryOptions, useQuery } from "@tanstack/react-query";
import type { ScanPolicy } from "@/features/scans/types";
import { api } from "@/lib/api-client";
import type { QueryConfig } from "@/lib/react-query";

/** What the safety policy did in a scan; 404 for a scan whose profile names no policy. */
export function getScanPolicy(scanId: string, signal?: AbortSignal) {
  return api.get<ScanPolicy>(`/scans/${encodeURIComponent(scanId)}/policy`, {
    signal,
  });
}

export function getScanPolicyQueryOptions(scanId: string) {
  return queryOptions({
    queryKey: ["scans", "detail", scanId, "policy"],
    queryFn: ({ signal }) => getScanPolicy(scanId, signal),
    // A scan's stored result never changes, and the scan card and every open unit sheet share this
    // query: one request per scan, also when the answer is the 404 of a scan without a policy.
    staleTime: Infinity,
    // An errored query is otherwise asked again by each observer that mounts; a 404 will not change.
    retryOnMount: false,
  });
}

export function useScanPolicy({
  scanId,
  queryConfig,
}: {
  scanId: string;
  queryConfig?: QueryConfig<typeof getScanPolicyQueryOptions>;
}) {
  return useQuery({ ...getScanPolicyQueryOptions(scanId), ...queryConfig });
}
