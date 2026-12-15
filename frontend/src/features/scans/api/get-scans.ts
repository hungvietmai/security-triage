import {
  keepPreviousData,
  queryOptions,
  useQuery,
} from "@tanstack/react-query";
import {
  isScanActive,
  SCAN_POLL_INTERVAL,
  SCANS_PAGE_SIZE,
  type ScanListPage,
  type ScanListQuery,
} from "@/features/scans/types";
import { api } from "@/lib/api-client";
import type { QueryConfig } from "@/lib/react-query";

export interface GetScansParams {
  /** 1-based, matching the `?page=` search param. */
  page: number;
  pageSize?: number;
  /** Lists one project's scans through `/projects/{id}/scans`. */
  projectId?: string;
  status?: ScanListQuery["status"];
  profile?: string;
  q?: string;
  sort?: ScanListQuery["sort"];
  /** Also list archived scans (hidden by default; scans in the trash never are). */
  includeArchived?: boolean;
}

export function getScans(
  {
    page,
    pageSize = SCANS_PAGE_SIZE,
    projectId,
    status,
    profile,
    q,
    sort,
    includeArchived,
  }: GetScansParams,
  signal?: AbortSignal,
): Promise<ScanListPage> {
  const path = projectId
    ? `/projects/${encodeURIComponent(projectId)}/scans`
    : "/scans";
  return api.get<ScanListPage>(path, {
    params: {
      limit: pageSize,
      offset: (page - 1) * pageSize,
      status: status ?? undefined,
      profile: profile || undefined,
      q: q || undefined,
      sort: sort ?? undefined,
      include_archived: includeArchived || undefined,
    },
    signal,
  });
}

export function getScansQueryOptions(params: GetScansParams) {
  return queryOptions({
    queryKey: ["scans", "list", params],
    queryFn: ({ signal }) => getScans(params, signal),
    placeholderData: keepPreviousData,
    // Poll only while a listed scan can still change state.
    refetchInterval: (query) =>
      query.state.data?.items.some((scan) => isScanActive(scan.status))
        ? SCAN_POLL_INTERVAL
        : false,
  });
}

export function useScans({
  queryConfig,
  ...params
}: GetScansParams & {
  queryConfig?: QueryConfig<typeof getScansQueryOptions>;
}) {
  return useQuery({ ...getScansQueryOptions(params), ...queryConfig });
}
