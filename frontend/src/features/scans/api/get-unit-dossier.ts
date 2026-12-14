import { queryOptions, useQuery } from "@tanstack/react-query";
import type { UnitDossier } from "@/features/scans/types";
import { api } from "@/lib/api-client";
import type { QueryConfig } from "@/lib/react-query";

export function unitDossierPath(scanId: string, unitId: string) {
  return `/scans/${encodeURIComponent(scanId)}/units/${encodeURIComponent(unitId)}/dossier`;
}

/** The evidence dossier of one unit of a scan with a safety policy (evidence-dossier-v1). */
export function getUnitDossier(
  scanId: string,
  unitId: string,
  signal?: AbortSignal,
) {
  return api.get<UnitDossier>(unitDossierPath(scanId, unitId), { signal });
}

export function getUnitDossierQueryOptions(scanId: string, unitId: string) {
  return queryOptions({
    queryKey: ["scans", "detail", scanId, "unit", unitId, "dossier"],
    queryFn: ({ signal }) => getUnitDossier(scanId, unitId, signal),
  });
}

export function useUnitDossier({
  scanId,
  unitId,
  queryConfig,
}: {
  scanId: string;
  unitId: string;
  queryConfig?: QueryConfig<typeof getUnitDossierQueryOptions>;
}) {
  return useQuery({
    ...getUnitDossierQueryOptions(scanId, unitId),
    ...queryConfig,
  });
}
