import {
  keepPreviousData,
  queryOptions,
  useQuery,
} from "@tanstack/react-query";
import { api } from "@/lib/api-client";
import type { QueryConfig } from "@/lib/react-query";
import {
  PROJECTS_PAGE_SIZE,
  type ProjectPage,
  type ProjectState,
} from "@/features/projects/types";

interface GetProjectsParams {
  /** 1-based, matching the `?page=` search param. */
  page: number;
  pageSize?: number;
  /** Archived or trashed projects instead of those in use (the API's default). */
  state?: ProjectState;
}

export function getProjects(
  { page, pageSize = PROJECTS_PAGE_SIZE, state }: GetProjectsParams,
  signal?: AbortSignal,
): Promise<ProjectPage> {
  return api.get<ProjectPage>("/projects", {
    params: { limit: pageSize, offset: (page - 1) * pageSize, state },
    signal,
  });
}

export function getProjectsQueryOptions({
  page,
  pageSize = PROJECTS_PAGE_SIZE,
  state,
}: GetProjectsParams) {
  return queryOptions({
    queryKey: ["projects", "list", { page, pageSize, ...(state && { state }) }],
    queryFn: ({ signal }) => getProjects({ page, pageSize, state }, signal),
    placeholderData: keepPreviousData,
  });
}

export function useProjects({
  queryConfig,
  ...params
}: GetProjectsParams & {
  queryConfig?: QueryConfig<typeof getProjectsQueryOptions>;
}) {
  return useQuery({ ...getProjectsQueryOptions(params), ...queryConfig });
}
