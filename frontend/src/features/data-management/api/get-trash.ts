import {
  keepPreviousData,
  queryOptions,
  useQuery,
} from "@tanstack/react-query";
import {
  TRASH_PAGE_SIZE,
  type TrashPage,
} from "@/features/data-management/types";
import { api } from "@/lib/api-client";
import type { QueryConfig } from "@/lib/react-query";

interface GetTrashParams {
  /** 1-based. */
  page: number;
  pageSize?: number;
}

export function getTrash(
  { page, pageSize = TRASH_PAGE_SIZE }: GetTrashParams,
  signal?: AbortSignal,
): Promise<TrashPage> {
  return api.get<TrashPage>("/data/trash", {
    params: { limit: pageSize, offset: (page - 1) * pageSize },
    signal,
  });
}

export function getTrashQueryOptions({
  page,
  pageSize = TRASH_PAGE_SIZE,
}: GetTrashParams) {
  return queryOptions({
    queryKey: ["data", "trash", { page, pageSize }],
    queryFn: ({ signal }) => getTrash({ page, pageSize }, signal),
    placeholderData: keepPreviousData,
  });
}

export function useTrash({
  queryConfig,
  ...params
}: GetTrashParams & {
  queryConfig?: QueryConfig<typeof getTrashQueryOptions>;
}) {
  return useQuery({ ...getTrashQueryOptions(params), ...queryConfig });
}
