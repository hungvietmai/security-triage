import { getRouteApi, Link, useNavigate } from "@tanstack/react-router";
import {
  ArrowLeftIcon,
  FileArchiveIcon,
  FolderXIcon,
  ShieldAlertIcon,
} from "lucide-react";
import { NotImplemented } from "@/components/common/not-implemented";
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
import { useReadiness } from "@/features/health/api/get-readiness";
import { useProject } from "@/features/projects/api/get-project";
import { ProjectDetails } from "@/features/projects/components/project-details";
import { CreateScanDialog } from "@/features/scans/components/create-scan-dialog";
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
  const { tab } = route.useSearch();
  const navigate = useNavigate();
  const project = useProject({ projectId });
  const profilesWithoutJoern = useProfilesWithoutJoern();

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

  return (
    <>
      <PageHeader
        title={data.name}
        description={data.description || undefined}
      />
      <Tabs
        value={tab}
        onValueChange={(value) =>
          void navigate({
            to: paths.project.path,
            params: { projectId },
            search: { tab: value as ProjectTab },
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
                  <CreateScanDialog
                    projectId={projectId}
                    profilesWithoutJoern={profilesWithoutJoern}
                  />
                }
              />
            </div>
            <NextSteps />
          </div>
        </TabsContent>
        <TabsContent value="sources" className="pt-4">
          <NotImplemented
            icon={FileArchiveIcon}
            title="Bản mã nguồn"
            description="Mỗi lượt quét tạo một snapshot bất biến từ package npm hoặc commit GitHub, có SHA-256 và nguồn gốc; xem trên trang của lượt quét. API chưa hỗ trợ liệt kê snapshot theo dự án."
            planned={[
              "Danh sách snapshot của dự án và quét lại trên cùng snapshot.",
              "Chọn thư mục, xem và lọc file, tự đóng gói ZIP rồi upload.",
              "Kiểm tra kích thước, số file, path traversal và symlink trước khi giải nén.",
            ]}
          />
        </TabsContent>
        <TabsContent value="scans" className="pt-4">
          <Card>
            <CardHeader>
              <CardTitle>Lượt quét</CardTitle>
              <CardDescription>
                Tạo scan mới; trang kết quả sẽ mở khi yêu cầu được tiếp nhận.
                API chưa hỗ trợ danh sách scan theo dự án.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <CreateScanDialog
                projectId={projectId}
                profilesWithoutJoern={profilesWithoutJoern}
              />
            </CardContent>
          </Card>
        </TabsContent>
        <TabsContent value="findings" className="pt-4">
          <NotImplemented
            icon={ShieldAlertIcon}
            title="Cảnh báo"
            description="Cảnh báo được xem theo từng lượt quét, gồm hàng đợi P1–P4 và bằng chứng. API chưa hỗ trợ tổng hợp cảnh báo theo dự án."
            planned={[
              "Tổng hợp cảnh báo của mọi lượt quét trong dự án.",
              "Tách riêng: sự đồng thuận giữa công cụ, mức ưu tiên và nhãn đánh giá độc lập.",
            ]}
          />
        </TabsContent>
      </Tabs>
    </>
  );
}
