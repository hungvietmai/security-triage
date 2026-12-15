import { getRouteApi, Link, useNavigate } from "@tanstack/react-router";
import { ArrowLeftIcon, FolderXIcon } from "lucide-react";
import { useState } from "react";
import { PageHeader } from "@/components/common/page-header";
import { QueryError } from "@/components/common/query-error";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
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
import { paths } from "@/config/paths";
import { PROJECT_TABS, type ProjectTab } from "@/app/routes/projects/search";
import { BulkActionsBar } from "@/features/data-management/components/bulk-actions-bar";
import { IncludeArchivedToggle } from "@/features/data-management/components/include-archived-toggle";
import { LifecycleActions } from "@/features/data-management/components/lifecycle-actions";
import { StateBadge } from "@/features/data-management/components/lifecycle-badges";
import { LifecycleBanner } from "@/features/data-management/components/lifecycle-banner";
import { ManageDataCard } from "@/features/data-management/components/manage-data-card";
import { useImpactDialog } from "@/features/data-management/hooks/use-impact-dialog";
import { useItemSelection } from "@/features/data-management/hooks/use-item-selection";
import { projectLifecycle } from "@/features/data-management/utils/lifecycle";
import { useReadiness } from "@/features/health/api/get-readiness";
import { useProject } from "@/features/projects/api/get-project";
import { ProjectDetails } from "@/features/projects/components/project-details";
import { CreateScanDialog } from "@/features/scans/components/create-scan-dialog";
import { ProjectSources } from "@/features/scans/components/project-sources";
import { ProjectScans } from "@/features/scans/components/project-scans";
import { ProjectUnits } from "@/features/scans/components/project-units";
import { snapshotName } from "@/features/scans/types";
import { profileChoice } from "@/features/scans/utils/profiles";
import { isApiError } from "@/lib/api-client";

const route = getRouteApi("/projects/$projectId");

const TAB_LABELS: Record<ProjectTab, string> = {
  overview: "Tổng quan",
  sources: "Mã nguồn",
  scans: "Lượt quét",
  findings: "Cảnh báo",
};

function ProjectSkeleton() {
  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <Skeleton className="h-8 w-64" />
        <Skeleton className="h-4 w-96 max-w-full" />
      </div>
      <Skeleton className="h-9 w-80" />
      <Skeleton className="h-64 w-full" />
    </div>
  );
}

function ProjectNotFound() {
  return (
    <Empty className="flex-none border border-dashed py-12">
      <EmptyHeader>
        <EmptyMedia variant="icon">
          <FolderXIcon />
        </EmptyMedia>
        <EmptyTitle>Không tìm thấy dự án</EmptyTitle>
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

function NextSteps() {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Bước tiếp theo</CardTitle>
        <CardDescription>
          Tạo scan từ phiên bản npm hoặc commit GitHub cố định.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <ol className="list-decimal space-y-2 pl-5 text-sm text-muted-foreground">
          <li>Chọn nguồn và tạo scan trong thông tin dự án.</li>
          <li>Theo dõi trạng thái từng công cụ phân tích trên trang scan.</li>
          <li>Lọc mức ưu tiên và xem bằng chứng của từng đơn vị.</li>
        </ol>
      </CardContent>
    </Card>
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

  return (
    <>
      <PageHeader
        title={data.name}
        description={data.description || undefined}
      />
      <LifecycleBanner
        item={projectItem}
        lifecycle={lifecycle}
        onChoose={impact.open}
      />
      {impact.dialog}
      <Tabs
        value={tab}
        onValueChange={(value) =>
          void navigate({
            to: paths.project.path,
            params: { projectId },
            // The configuration filter stays when the tab changes.
            search: { ...search, tab: value as ProjectTab },
            replace: true,
          })
        }
      >
        <TabsList variant="line">
          {PROJECT_TABS.map((value) => (
            <TabsTrigger key={value} value={value}>
              {TAB_LABELS[value]}
            </TabsTrigger>
          ))}
        </TabsList>
        <TabsContent value="overview" className="pt-4">
          <div className="grid gap-4 lg:grid-cols-3">
            <div className="lg:col-span-2">
              <ProjectDetails
                project={data}
                scanAction={
                  closedReason ? (
                    <p className="text-sm text-muted-foreground">
                      {closedReason}
                    </p>
                  ) : (
                    <CreateScanDialog
                      projectId={projectId}
                      profilesWithoutJoern={profilesWithoutJoern}
                    />
                  )
                }
              />
            </div>
            <NextSteps />
            <div className="lg:col-span-2">
              <ManageDataCard
                item={projectItem}
                lifecycle={lifecycle}
                onChoose={impact.open}
              />
            </div>
          </div>
        </TabsContent>
        <TabsContent value="sources" className="pt-4">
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
        <TabsContent value="scans" className="pt-4">
          <ProjectScans
            key={projectId}
            projectId={projectId}
            profilesWithoutJoern={profilesWithoutJoern}
            includeArchived={archivedScans}
            closedReason={closedReason}
            toolbar={
              <div className="space-y-2">
                <IncludeArchivedToggle
                  id="project-scans-include-archived"
                  label="Hiện lượt quét đã lưu trữ"
                  checked={archivedScans}
                  onChange={setArchivedScans}
                />
                <BulkActionsBar
                  items={scanSelection.items}
                  actions={["archive", "unarchive", "trash"]}
                  protectedCount={scanSelection.protectedCount}
                  onClear={scanSelection.clear}
                />
              </div>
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
        <TabsContent value="findings" className="pt-4">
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
