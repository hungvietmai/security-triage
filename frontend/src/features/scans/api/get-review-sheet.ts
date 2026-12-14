import { queryOptions, useQuery } from "@tanstack/react-query";
import type { ReviewSheet } from "@/features/scans/types";
import { api } from "@/lib/api-client";
import type { QueryConfig } from "@/lib/react-query";

/** The scan's review sheet: the current verdict of every reviewed unit and the verdict counts. */
export function getReviewSheet(scanId: string, signal?: AbortSignal) {
  return api.get<ReviewSheet>(`/scans/${encodeURIComponent(scanId)}/reviews`, {
    signal,
  });
}

export function getReviewSheetQueryOptions(scanId: string) {
  return queryOptions({
    // The scan card and the units table share this query: one request per scan page.
    queryKey: ["scans", "detail", scanId, "reviews"],
    queryFn: ({ signal }) => getReviewSheet(scanId, signal),
  });
}

export function useReviewSheet({
  scanId,
  queryConfig,
}: {
  scanId: string;
  queryConfig?: QueryConfig<typeof getReviewSheetQueryOptions>;
}) {
  return useQuery({ ...getReviewSheetQueryOptions(scanId), ...queryConfig });
}
