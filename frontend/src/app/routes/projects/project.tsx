import { getRouteApi, Link, useNavigate } from "@tanstack/react-router";
import {
  ArrowLeftIcon,
  ArrowRightIcon,
  CalendarIcon,
  FileArchiveIcon,
  FolderXIcon,
  HashIcon,
  LayoutDashboardIcon,
  ScanSearchIcon,
  ShieldAlertIcon,
  type LucideIcon,
} from "lucide-react";
import { useState } from "react";
import { PageHeader } from "@/components/common/page-header";
import { QueryError } from "@/components/common/query-error";
import { SectionCard } from "@/components/common/section-card";
import { ToneBadge } from "@/components/common/tone-badge";
import { Button } from "@/components/ui/button";
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { paths } from "@/config/paths";
import { PROJECT_TABS, type ProjectTab } from "@/app/routes/projects/search";
import { BulkActionsBar } from "@/features/data-management/components/bulk-actions-bar";
import { IncludeArchivedToggle } from "@/features/data-management/components/include-archived-toggle";
import { LifecycleActions } from "@/features/data-management/components/lifecycle-actions";
import {
  ProtectionBadge,
  StateBadge,
} from "@/features/data-management/components/lifecycle-badges";
import { LifecycleBanner } from "@/features/data-management/components/lifecycle-banner";
import { ManageDataCard } from "@/features/data-management/components/manage-data-card";
import { useImpactDialog } from "@/features/data-management/hooks/use-impact-dialog";
import { useItemSelection } from "@/features/data-management/hooks/use-item-selection";
import type { LifecycleRead } from "@/features/data-management/types";
import { projectLifecycle } from "@/features/data-management/utils/lifecycle";
import { useReadiness } from "@/features/health/api/get-readiness";
import { useProject } from "@/features/projects/api/get-project";
import { ProjectDetails } from "@/features/projects/components/project-details";
import type { Project } from "@/features/projects/types";
import { CreateScanDialog } from "@/features/scans/components/create-scan-dialog";
import { ProjectSources } from "@/features/scans/components/project-sources";
import { ProjectScans } from "@/features/scans/components/project-scans";
import { ProjectUnits } from "@/features/scans/components/project-units";
import { snapshotName } from "@/features/scans/types";
import { profileChoice } from "@/features/scans/utils/profiles";
import { isApiError } from "@/lib/api-client";
import { formatDateTime, formatRelative, shortId } from "@/utils/format";

const route = getRouteApi("/projects/$projectId");

const TAB_LABELS: Record<ProjectTab, string> = {
  overview: "Tổng quan",
  sources: "Mã nguồn",
  scans: "Lượt quét",
  findings: "Cảnh báo",
};

// The same icons as the sidebar's pages of the same name.
const TAB_ICONS: Record<ProjectTab, LucideIcon> = {
  overview: LayoutDashboardIcon,
  sources: FileArchiveIcon,
  scans: ScanSearchIcon,
  findings: ShieldAlertIcon,
};

// The workflow of a project, step by step, each with the tab that holds it.
const NEXT_STEPS: { text: string; tab: ProjectTab; link: string }[] = [
  {
    text: "Chọn nguồn và tạo scan.",
    tab: "sources",
    link: "Bản mã nguồn của dự án",
  },
  {
    text: "Theo dõi trạng thái từng công cụ phân tích trên trang scan.",
    tab: "scans",
    link: "Lượt quét của dự án",
  },
  {
    text: "Lọc mức ưu tiên và xem bằng chứng của từng đơn vị.",
    tab: "findings",
    link: "Cảnh báo của dự án",
  },
];

function ProjectSkeleton() {
  return (
    <div className="space-y-6">
      <div className="space-y-3">
        <Skeleton className="h-3 w-16" />
        <Skeleton className="h-8 w-80 max-w-full" />
        <Skeleton className="h-4 w-[32rem] max-w-full" />
        <div className="flex gap-4">
          <Skeleton className="h-5 w-28" />
          <Skeleton className="h-5 w-20" />
        </div>
      </div>
      <Skeleton className="h-11 w-96 max-w-full" />
      <div className="grid gap-6 lg:grid-cols-3">
        <Skeleton className="h-72 w-full rounded-xl lg:col-span-2" />
        <Skeleton className="h-72 w-full rounded-xl" />
      </div>
    </div>
  );
}

function ProjectNotFound() {
  return (
    <Empty className="flex-none rounded-xl border border-dashed bg-card py-14">
      <EmptyHeader>
        <EmptyMedia variant="icon">
          <FolderXIcon />
        </EmptyMedia>
        <EmptyTitle role="heading" aria-level={1}>
          Không tìm thấy dự án
        </EmptyTitle>
        <EmptyDescription>
          Dự án này không tồn tại hoặc đường dẫn không đúng.
        </EmptyDescription>
      </EmptyHeader>
      <EmptyContent>
        <Button variant="outline" asChild>
          <Link to={paths.projects.path} search={{ page: 1 }}>
            <ArrowLeftIcon data-icon="inline-start" />
            Danh sách dự án
          </Link>
        </Button>
      </EmptyContent>
    </Empty>
  );
}

/** The facts under the project's name: when it was made, its ID, its data state and protection. */
function ProjectMeta({
  project,
  lifecycle,
}: {
  project: Project;
  lifecycle: LifecycleRead;
}) {
  return (
    <>
      <span className="inline-flex items-center gap-1.5">
        <CalendarIcon aria-hidden className="size-4" />
        Tạo{" "}
        <Tooltip>
          <TooltipTrigger asChild>
            <time dateTime={project.created_at}>
              {formatRelative(project.created_at)}
            </time>
          </TooltipTrigger>
          <TooltipContent>{formatDateTime(project.created_at)}</TooltipContent>
        </Tooltip>
      </span>
      <span className="inline-flex items-center gap-1.5">
        <HashIcon aria-hidden className="size-4" />
        <span className="sr-only">Mã dự án rút gọn</span>
        <code className="font-mono text-xs">{shortId(project.id)}</code>
      </span>
      <span className="inline-flex flex-wrap items-center gap-1.5">
        {lifecycle.state === "active" ? (
          <ToneBadge tone="success">Đang dùng</ToneBadge>
        ) : (
          <StateBadge lifecycle={lifecycle} />
        )}
        <ProtectionBadge lifecycle={lifecycle} />
      </span>
    </>
  );
}

function NextSteps({ projectId }: { projectId: string }) {
  return (
    <SectionCard
      title="Bước tiếp theo"
      description="Tạo scan từ phiên bản npm hoặc commit GitHub cố định."
    >
      <ol className="relative space-y-5">
        {NEXT_STEPS.map((step, index) => (
          <li key={step.tab} className="relative flex gap-3">
            {index < NEXT_STEPS.length - 1 && (
              <span
                aria-hidden
                className="absolute top-7 bottom-[-1.25rem] left-3 w-px bg-border"
              />
            )}
            <span
              aria-hidden
              className="relative flex size-6 shrink-0 items-center justify-center rounded-full bg-primary/10 text-xs font-semibold text-primary tabular-nums"
            >
              {index + 1}
            </span>
            <div className="min-w-0 space-y-1 pt-0.5">
              <p className="text-sm leading-snug">{step.text}</p>
              <Link
                to={paths.project.path}
                params={{ projectId }}
                // The configuration filter stays, as when a tab is chosen.
                search={(previous) => ({ ...previous, tab: step.tab })}
                replace
                className="inline-flex items-center gap-1 rounded-sm text-xs font-medium text-primary underline-offset-2 hover:underline"
              >
                {step.link}
                <ArrowRightIcon aria-hidden className="size-3" />
              </Link>
            </div>
          </li>
        ))}
      </ol>
    </SectionCard>
  );
}

/** Profiles whose rule G9 needs Joern while no live worker has it, per the system check. */
function useProfilesWithoutJoern(): string[] {
  const readiness = useReadiness();
  const workers = readiness.data?.workers ?? [];
  if (workers.length === 0 || workers.some((worker) => worker.tools?.joern))
    return [];
  return workers.flatMap((worker) => worker.joern_profiles ?? []);
}

export function ProjectRoute() {
  const { projectId } = route.useParams();
  const search = route.useSearch();
  const { tab } = search;
  const navigate = useNavigate();
  const project = useProject({ projectId });
  const profilesWithoutJoern = useProfilesWithoutJoern();
  // Data management: archived records in the tabs, and the scans chosen for a bulk action.
  const [archivedSources, setArchivedSources] = useState(false);
  const [archivedScans, setArchivedScans] = useState(false);
  const scanSelection = useItemSelection();
  // One impact dialog for the page: it outlives the button that opened it. After a permanent
  // deletion the page has nothing left to show: the trash is where the user came from.
  const impact = useImpactDialog((action, result) => {
    if (action === "purge" && result.done > 0)
      void navigate({ to: paths.trash.path, search: { page: 1 } });
  });

  if (project.isPending) return <ProjectSkeleton />;
  if (project.isError) {
    if (isApiError(project.error, 404)) return <ProjectNotFound />;
    return (
      <QueryError
        error={project.error}
        onRetry={() => void project.refetch()}
        retrying={project.isFetching}
      />
    );
  }

  const data = project.data;
  const lifecycle = projectLifecycle(data);
  const closedReason =
    lifecycle.state === "trashed"
      ? "Dự án đang ở Thùng rác: khôi phục để quét hay tải mã nguồn lên."
      : lifecycle.state === "archived"
        ? "Dự án đang được lưu trữ: bỏ lưu trữ để quét hay tải mã nguồn lên."
        : undefined;
  const projectItem = {
    kind: "project" as const,
    id: data.id,
    label: data.name,
  };
  const openTab = (value: ProjectTab) =>
    void navigate({
      to: paths.project.path,
      params: { projectId },
      // The configuration filter stays when the tab changes.
      search: { ...search, tab: value },
      replace: true,
    });

  return (
    <>
      <PageHeader
        eyebrow="Dự án"
        title={data.name}
        description={data.description || undefined}
        meta={<ProjectMeta project={data} lifecycle={lifecycle} />}
        // Creating a scan is the project's main action, on every tab; a project put away gets
        // none (the banner below says why and how to bring it back).
        actions={
          closedReason ? undefined : (
            <CreateScanDialog
              projectId={projectId}
              profilesWithoutJoern={profilesWithoutJoern}
              trigger={
                <Button>
                  <ScanSearchIcon data-icon="inline-start" />
                  Tạo scan
                </Button>
              }
            />
          )
        }
      />
      <LifecycleBanner
        item={projectItem}
        lifecycle={lifecycle}
        onChoose={impact.open}
      />
      {impact.dialog}
      <Tabs
        value={tab}
        onValueChange={(value) => openTab(value as ProjectTab)}
        className="gap-6"
      >
        <div className="sticky top-14 z-[5] -mx-4 border-b bg-background/90 px-4 backdrop-blur supports-[backdrop-filter]:bg-background/75 md:-mx-6 md:px-6 lg:-mx-8 lg:px-8">
          <TabsList
            variant="line"
            aria-label="Mục của dự án"
            className="-mb-px w-full [scrollbar-width:none] justify-start gap-1 overflow-x-auto rounded-none p-0 group-data-horizontal/tabs:h-auto"
          >
            {PROJECT_TABS.map((value) => {
              const Icon = TAB_ICONS[value];
              return (
                <TabsTrigger
                  key={value}
                  value={value}
                  className="h-11 flex-none rounded-none px-2.5 text-muted-foreground after:bg-primary group-data-horizontal/tabs:after:bottom-0 hover:text-foreground sm:px-3 dark:text-muted-foreground data-active:text-foreground max-sm:[&>svg]:hidden"
                >
                  <Icon aria-hidden />
                  {TAB_LABELS[value]}
                </TabsTrigger>
              );
            })}
          </TabsList>
        </div>
        <TabsContent value="overview">
          {/* On a phone the next steps come right after the details, before data management. */}
          <div className="grid items-start gap-6 lg:grid-cols-3">
            <div className="lg:col-span-2">
              <ProjectDetails
                project={data}
                scanAction={closedReason && <p>{closedReason}</p>}
              />
            </div>
            <div className="lg:row-span-2">
              <NextSteps projectId={projectId} />
            </div>
            <div className="lg:col-span-2">
              <ManageDataCard
                item={projectItem}
                lifecycle={lifecycle}
                onChoose={impact.open}
              />
            </div>
          </div>
        </TabsContent>
        <TabsContent value="sources">
          <ProjectSources
            key={projectId}
            projectId={projectId}
            profilesWithoutJoern={profilesWithoutJoern}
            includeArchived={archivedSources}
            closedReason={closedReason}
            toolbar={
              <IncludeArchivedToggle
                id="sources-include-archived"
                label="Hiện bản đã lưu trữ"
                checked={archivedSources}
                onChange={setArchivedSources}
              />
            }
            renderBadges={(snapshot) => (
              <StateBadge lifecycle={snapshot.lifecycle} />
            )}
            renderActions={(snapshot) =>
              snapshot.lifecycle.held_by ? null : (
                <LifecycleActions
                  size="sm"
                  item={{
                    kind: "snapshot",
                    id: snapshot.id,
                    label: snapshotName(snapshot),
                  }}
                  lifecycle={snapshot.lifecycle}
                  onChoose={impact.open}
                />
              )
            }
          />
        </TabsContent>
        <TabsContent value="scans">
          <ProjectScans
            key={projectId}
            projectId={projectId}
            includeArchived={archivedScans}
            closedReason={closedReason}
            toolbar={
              <IncludeArchivedToggle
                id="project-scans-include-archived"
                label="Hiện lượt quét đã lưu trữ"
                checked={archivedScans}
                onChange={setArchivedScans}
              />
            }
            bulkActions={
              <BulkActionsBar
                items={scanSelection.items}
                actions={["archive", "unarchive", "trash"]}
                protectedCount={scanSelection.protectedCount}
                onClear={scanSelection.clear}
              />
            }
            selection={{
              selected: scanSelection.ids,
              onToggle: (scan, checked) =>
                scanSelection.toggle(
                  {
                    kind: "scan",
                    id: scan.id,
                    label: `lượt quét ${scan.id.slice(0, 8)}`,
                    protected: scan.lifecycle.protection !== null,
                  },
                  checked,
                ),
            }}
            renderBadges={(scan) => <StateBadge lifecycle={scan.lifecycle} />}
          />
        </TabsContent>
        <TabsContent value="findings">
          <ProjectUnits
            key={projectId}
            projectId={projectId}
            profile={profileChoice(search.profile)}
            research={search.research ?? false}
            onProfileChange={(next) =>
              void navigate({
                to: paths.project.path,
                params: { projectId },
                search: {
                  ...search,
                  ...next,
                  research: (next.research ?? search.research) || undefined,
                },
              })
            }
          />
        </TabsContent>
      </Tabs>
    </>
  );
}
