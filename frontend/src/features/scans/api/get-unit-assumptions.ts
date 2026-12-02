import { queryOptions, useQuery } from "@tanstack/react-query";
import type { UnitAssumptions } from "@/features/scans/types";
import { api } from "@/lib/api-client";
import type { QueryConfig } from "@/lib/react-query";

/** What a filtered unit's decision rests on, derived at read time (filter-assumptions-v1). */
export function getUnitAssumptions(
  scanId: string,
  unitId: string,
  signal?: AbortSignal,
) {
  return api.get<UnitAssumptions>(
    `/scans/${encodeURIComponent(scanId)}/units/${encodeURIComponent(unitId)}/assumptions`,
    { signal },
  );
}

export function getUnitAssumptionsQueryOptions(scanId: string, unitId: string) {
  return queryOptions({
    queryKey: ["scans", "detail", scanId, "unit", unitId, "assumptions"],
    queryFn: ({ signal }) => getUnitAssumptions(scanId, unitId, signal),
  });
}

export function useUnitAssumptions({
  scanId,
  unitId,
  queryConfig,
}: {
  scanId: string;
  unitId: string;
  queryConfig?: QueryConfig<typeof getUnitAssumptionsQueryOptions>;
}) {
  return useQuery({
    ...getUnitAssumptionsQueryOptions(scanId, unitId),
    ...queryConfig,
  });
}
