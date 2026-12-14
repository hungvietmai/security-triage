import { Link } from "@tanstack/react-router";
import {
  ArrowRightIcon,
  CheckCircle2Icon,
  CircleDashedIcon,
  ClipboardCheckIcon,
  FileArchiveIcon,
  FolderKanbanIcon,
  ScanSearchIcon,
  ShieldAlertIcon,
  type LucideIcon,
} from "lucide-react";
import { PageHeader } from "@/components/common/page-header";
import { QueryError } from "@/components/common/query-error";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { paths } from "@/config/paths";
import { ServiceStatusList } from "@/features/health/components/service-status-list";
import { CreateProjectDialog } from "@/features/projects/components/create-project-dialog";
import { RecentProjects } from "@/features/projects/components/recent-projects";
import { useOverview } from "@/features/scans/api/get-overview";
import { RecentScans } from "@/features/scans/components/recent-scans";
import { OVERVIEW_SCOPE_NOTE } from "@/features/scans/types";

// Mirrors docs/architecture.md; update as milestones land.
const PIPELINE: { title: string; detail: string; done: boolean }[] = [
  { title: "Quản lý dự án", detail: "Tạo, liệt kê và xem dự án", done: true },
  {
    title: "Nạp mã nguồn",
    detail:
      "Package npm, commit GitHub cố định hoặc ZIP/thư mục tải lên; lưu snapshot có SHA-256",
    done: true,
  },
  {
    title: "Quét Semgrep, CodeQL, Bandit và ESLint",
    detail:
      "Phiên bản đã ghim; Joern chỉ có khi worker được dựng kèm (chế độ Rà sâu, quy tắc G9). Lưu SARIF thô, log, thời gian và lỗi",
    done: true,
  },
  {
    title: "Năm nhóm CWE trong một lượt quét",
    detail:
      "CWE-78, CWE-22, CWE-89, CWE-79, CWE-918: gộp cảnh báo theo vị trí, xếp P1–P4/U theo chính sách của từng nhóm",
    done: true,
  },
  {
    title: "Lọc theo bằng chứng",
    detail:
      "Chỉ CWE-78 và CWE-22 có quy tắc lọc; CWE-89, CWE-79, CWE-918 chỉ phát hiện và giữ. Mục đã lọc vẫn xem lại được cùng lý do",
    done: true,
  },
  {
    title: "Danh sách lượt quét và số liệu tổng quan",
    detail:
      "Danh sách lượt quét theo dự án và toàn hệ thống, số liệu tổng quan; người rà ghi kết luận riêng, không lẫn với kết quả phân tích",
    done: true,
  },
];

// Vietnamese digit grouping (1.234), as in the rest of the interface.
const num = (value: number) => value.toLocaleString("vi-VN");
const NO_RESULT_HINT = "Chưa có lượt quét nào có kết quả";

function StatCard({
  title,
  icon: Icon,
  value,
  hint,
  loading = false,
}: {
  title: string;
  icon: LucideIcon;
  value: string | number;
  hint: string;
  loading?: boolean;
}) {
  return (
    <Card size="sm">
      <CardHeader>
        <CardDescription>{title}</CardDescription>
        <CardAction>
          <Icon className="size-4 text-muted-foreground" />
        </CardAction>
        <CardTitle className="text-2xl tabular-nums">
          {loading ? (
            <Skeleton className="h-8 w-12" />
          ) : typeof value === "number" ? (
            num(value)
          ) : (
            value
          )}
        </CardTitle>
      </CardHeader>
      <CardContent className="text-xs text-muted-foreground">
        {hint}
      </CardContent>
    </Card>
  );
}

function PipelineProgress() {
  return (
    <ol className="grid gap-4 md:grid-cols-3 xl:grid-cols-6">
      {PIPELINE.map((step, index) => (
        <li key={step.title} className="flex gap-3 md:flex-col md:gap-2">
          <div className="flex items-center gap-2">
            {step.done ? (
              <CheckCircle2Icon className="size-5 shrink-0 text-emerald-600 dark:text-emerald-400" />
            ) : (
              <CircleDashedIcon className="size-5 shrink-0 text-muted-foreground" />
            )}
            <span className="text-xs text-muted-foreground tabular-nums">
              Bước {index + 1}
            </span>
          </div>
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
              {step.title}
              {!step.done && (
                <Badge variant="outline" className="font-normal">
                  Chưa có
                </Badge>
              )}
            </div>
            <p className="text-xs text-muted-foreground">{step.detail}</p>
          </div>
        </li>
      ))}
    </ol>
  );
}

export function DashboardRoute() {
  const overview = useOverview();
  const data = overview.data;
  const loading = overview.isPending;
  // The cause and the retry are in the alert above the cards; each card only says it has no number.
  const unavailable = overview.isError ? "Không tải được" : null;
  // Without a scan that holds a result there is nothing to count: "—", never a 0 that reads as
  // "no findings".
  const counted = data !== undefined && data.result_scans > 0;
  const value = (read: (overview: NonNullable<typeof data>) => number) =>
    data ? read(data) : "—";

  return (
    <>
      <PageHeader
        title="Tổng quan"
        description="Sàng lọc và xếp ưu tiên cảnh báo lỗ hổng từ Semgrep, CodeQL, Bandit và ESLint cho JavaScript và Python."
        actions={<CreateProjectDialog />}
      />

      {overview.isError && (
        <QueryError
          error={overview.error}
          title="Không tải được số liệu tổng quan"
          onRetry={() => void overview.refetch()}
          retrying={overview.isFetching}
        />
      )}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <StatCard
          title="Dự án"
          icon={FolderKanbanIcon}
          value={value((o) => o.projects)}
          hint={unavailable ?? "Tổng số dự án"}
          loading={loading}
        />
        <StatCard
          title="Bản mã nguồn"
          icon={FileArchiveIcon}
          value={value((o) => o.snapshots)}
          hint={unavailable ?? "Tổng số bản mã nguồn đã lưu"}
          loading={loading}
        />
        <StatCard
          title="Lượt quét"
          icon={ScanSearchIcon}
          value={value((o) => o.scans.total)}
          hint={
            unavailable ??
            (data
              ? `${num(data.scans.queued + data.scans.running)} đang chạy/chờ`
              : "")
          }
          loading={loading}
        />
        <StatCard
          title="Mục cần rà"
          icon={ShieldAlertIcon}
          value={counted ? data.units.review : "—"}
          hint={
            unavailable ??
            (!data
              ? ""
              : counted
                ? `Tham khảo ${num(data.units.reference)} · Đã lọc ${num(data.units.filtered)} · Ngoài phạm vi ${num(data.units.out_of_scope)}. ${OVERVIEW_SCOPE_NOTE[data.scope]}`
                : NO_RESULT_HINT)
          }
          loading={loading}
        />
        <StatCard
          title="Đã thẩm định"
          icon={ClipboardCheckIcon}
          value={
            counted
              ? `${num(data.verdicts.reviewed_on_review_list)} / ${num(data.units.review)}`
              : "—"
          }
          hint={
            unavailable ??
            (!data
              ? ""
              : counted
                ? "Mục rà chính đã có kết luận của người rà, tách khỏi kết quả phân tích"
                : NO_RESULT_HINT)
          }
          loading={loading}
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Dự án gần đây</CardTitle>
            <CardDescription>5 dự án được tạo gần nhất</CardDescription>
            <CardAction>
              <Button variant="ghost" size="sm" asChild>
                <Link to={paths.projects.path}>
                  Xem tất cả
                  <ArrowRightIcon data-icon="inline-end" />
                </Link>
              </Button>
            </CardAction>
          </CardHeader>
          <CardContent>
            <RecentProjects />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Dịch vụ</CardTitle>
            <CardDescription>Tự kiểm tra lại mỗi 15 giây</CardDescription>
            <CardAction>
              <Button variant="ghost" size="sm" asChild>
                <Link to={paths.system.path}>Chi tiết</Link>
              </Button>
            </CardAction>
          </CardHeader>
          <CardContent>
            <ServiceStatusList />
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Lượt quét gần đây</CardTitle>
          <CardDescription>5 lượt quét được tạo gần nhất</CardDescription>
          <CardAction>
            <Button variant="ghost" size="sm" asChild>
              <Link to={paths.scans.path}>
                Xem tất cả
                <ArrowRightIcon data-icon="inline-end" />
              </Link>
            </Button>
          </CardAction>
        </CardHeader>
        <CardContent>
          <RecentScans />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Tiến độ quy trình</CardTitle>
          <CardDescription>
            Các bước của pipeline và trạng thái triển khai hiện tại
          </CardDescription>
        </CardHeader>
        <CardContent>
          <PipelineProgress />
        </CardContent>
      </Card>
    </>
  );
}
