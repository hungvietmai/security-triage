import { queryOptions, useQuery } from "@tanstack/react-query";
import type { UnitReviewHistory } from "@/features/scans/types";
import { api } from "@/lib/api-client";
import type { QueryConfig } from "@/lib/react-query";

/** A unit's current verdict and every earlier one, newest first. */
export function getUnitReviews(
  scanId: string,
  unitId: string,
  signal?: AbortSignal,
) {
  return api.get<UnitReviewHistory>(
    `/scans/${encodeURIComponent(scanId)}/units/${encodeURIComponent(unitId)}/reviews`,
    { signal },
  );
}

export function getUnitReviewsQueryOptions(scanId: string, unitId: string) {
  return queryOptions({
    queryKey: ["scans", "detail", scanId, "unit", unitId, "reviews"],
    queryFn: ({ signal }) => getUnitReviews(scanId, unitId, signal),
  });
}

export function useUnitReviews({
  scanId,
  unitId,
  queryConfig,
}: {
  scanId: string;
  unitId: string;
  queryConfig?: QueryConfig<typeof getUnitReviewsQueryOptions>;
}) {
  return useQuery({
    ...getUnitReviewsQueryOptions(scanId, unitId),
    ...queryConfig,
  });
}
