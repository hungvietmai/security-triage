import type { QueryClient } from "@tanstack/react-query";
import {
  createBrowserHistory,
  createRootRouteWithContext,
  createRoute,
  createRouter,
  lazyRouteComponent,
  type RouterHistory,
} from "@tanstack/react-router";
import { findingsSearchSchema } from "@/app/routes/findings-search";
import { dashboardSearchSchema } from "@/app/routes/profile-search";
import { ProjectCrumb } from "@/app/routes/projects/project-crumb";
import {
  projectSearchSchema,
  projectsSearchSchema,
} from "@/app/routes/projects/search";
import { RootRoute } from "@/app/routes/root";
import { trashSearchSchema } from "@/app/routes/trash-search";
import { NotFoundRoute } from "@/app/routes/not-found";
import { RouteErrorFallback } from "@/components/errors/route-error-fallback";
import { paths } from "@/config/paths";
import { getTrashQueryOptions } from "@/features/data-management/api/get-trash";
import { getReadinessQueryOptions } from "@/features/health/api/get-readiness";
import { getProjectQueryOptions } from "@/features/projects/api/get-project";
import { getProjectsQueryOptions } from "@/features/projects/api/get-projects";
import { getComparisonQueryOptions } from "@/features/scans/api/get-comparison";
import { getScanQueryOptions } from "@/features/scans/api/get-scan";
import { scansListSearchSchema } from "@/app/routes/scans/list-search";
import { scanSearchSchema } from "@/app/routes/scans/search";
import "@/types/router";

// Pages are split per route. Loaders only start fetching (hover preload
// included); pages render their own pending and error states.
const rootRoute = createRootRouteWithContext<{ queryClient: QueryClient }>()({
  component: RootRoute,
  notFoundComponent: NotFoundRoute,
});

const dashboardRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: paths.dashboard.path,
  component: lazyRouteComponent(
    () => import("@/app/routes/dashboard"),
    "DashboardRoute",
  ),
  staticData: { crumb: paths.dashboard.label },
  validateSearch: dashboardSearchSchema,
  loader: ({ context }) => {
    void context.queryClient.prefetchQuery(
      getProjectsQueryOptions({ page: 1 }),
    );
  },
});

const projectsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "projects",
  staticData: { crumb: paths.projects.label },
});

const projectsIndexRoute = createRoute({
  getParentRoute: () => projectsRoute,
  path: "/",
  component: lazyRouteComponent(
    () => import("@/app/routes/projects/projects"),
    "ProjectsRoute",
  ),
  validateSearch: projectsSearchSchema,
  loaderDeps: ({ search }) => ({ page: search.page, state: search.state }),
  loader: ({ context, deps }) => {
    void context.queryClient.prefetchQuery(
      getProjectsQueryOptions({ page: deps.page, state: deps.state }),
    );
  },
});

const projectRoute = createRoute({
  getParentRoute: () => projectsRoute,
  path: "$projectId",
  component: lazyRouteComponent(
    () => import("@/app/routes/projects/project"),
    "ProjectRoute",
  ),
  staticData: { crumb: ProjectCrumb },
  validateSearch: projectSearchSchema,
  loader: ({ context, params }) => {
    void context.queryClient.prefetchQuery(
      getProjectQueryOptions(params.projectId),
    );
  },
});

const scansRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "scans",
  component: lazyRouteComponent(
    () => import("@/app/routes/scans"),
    "ScansRoute",
  ),
  staticData: { crumb: paths.scans.label },
  validateSearch: scansListSearchSchema,
});

const findingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "findings",
  component: lazyRouteComponent(
    () => import("@/app/routes/findings"),
    "FindingsRoute",
  ),
  staticData: { crumb: paths.findings.label },
  validateSearch: findingsSearchSchema,
});

const scanRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: paths.scan.path,
  component: lazyRouteComponent(
    () => import("@/app/routes/scans/scan"),
    "ScanRoute",
  ),
  staticData: { crumb: paths.scan.label },
  validateSearch: scanSearchSchema,
  loader: ({ context, params }) => {
    void context.queryClient.prefetchQuery(getScanQueryOptions(params.scanId));
  },
});

const scanCompareRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: paths.scanCompare.path,
  component: lazyRouteComponent(
    () => import("@/app/routes/scans/compare"),
    "ScanCompareRoute",
  ),
  staticData: { crumb: paths.scanCompare.label },
  loader: ({ context, params }) => {
    void context.queryClient.prefetchQuery(
      getComparisonQueryOptions(params.scanId, params.baselineId),
    );
  },
});

const systemRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "system",
  component: lazyRouteComponent(
    () => import("@/app/routes/system"),
    "SystemRoute",
  ),
  staticData: { crumb: paths.system.label },
  loader: ({ context }) => {
    void context.queryClient.prefetchQuery(getReadinessQueryOptions());
  },
});

const trashRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "trash",
  component: lazyRouteComponent(
    () => import("@/app/routes/trash"),
    "TrashRoute",
  ),
  staticData: { crumb: paths.trash.label },
  validateSearch: trashSearchSchema,
  loaderDeps: ({ search }) => ({ page: search.page }),
  loader: ({ context, deps }) => {
    void context.queryClient.prefetchQuery(
      getTrashQueryOptions({ page: deps.page }),
    );
  },
});

const routeTree = rootRoute.addChildren([
  dashboardRoute,
  projectsRoute.addChildren([projectsIndexRoute, projectRoute]),
  scansRoute,
  scanRoute,
  scanCompareRoute,
  findingsRoute,
  trashRoute,
  systemRoute,
]);

/** Tests pass their own QueryClient and a memory history. */
export function createAppRouter({
  queryClient,
  history = createBrowserHistory(),
}: {
  queryClient: QueryClient;
  history?: RouterHistory;
}) {
  return createRouter({
    routeTree,
    history,
    context: { queryClient },
    defaultErrorComponent: RouteErrorFallback,
    defaultPreload: "intent",
    // TanStack Query owns caching; always rerun the (non-blocking) loaders.
    defaultPreloadStaleTime: 0,
    scrollRestoration: true,
  });
}

declare module "@tanstack/react-router" {
  interface Register {
    router: ReturnType<typeof createAppRouter>;
  }
}
