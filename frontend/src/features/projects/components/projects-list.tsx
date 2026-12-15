import { Link } from "@tanstack/react-router";
import type { ReactNode } from "react";
import {
  ArchiveIcon,
  FolderKanbanIcon,
  SearchXIcon,
  Trash2Icon,
  type LucideIcon,
} from "lucide-react";
import { PaginationBar } from "@/components/common/pagination-bar";
import { QueryError } from "@/components/common/query-error";
import { TableFrame } from "@/components/common/table-frame";
import { Button } from "@/components/ui/button";
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { paths } from "@/config/paths";
import { useProjects } from "@/features/projects/api/get-projects";
import { CreateProjectDialog } from "@/features/projects/components/create-project-dialog";
import {
  ProjectsTable,
  type ProjectSelection,
} from "@/features/projects/components/projects-table";
import {
  PROJECTS_PAGE_SIZE,
  type Project,
  type ProjectState,
} from "@/features/projects/types";

const EMPTY_STATE: Record<
  Exclude<ProjectState, "active">,
  { title: string; description: string; icon: LucideIcon }
> = {
  archived: {
    title: "Không có dự án đã lưu trữ",
    description: "Dự án được lưu trữ sẽ hiện ở đây; bỏ lưu trữ để dùng lại.",
    icon: ArchiveIcon,
  },
  trashed: {
    title: "Thùng rác không có dự án",
    description:
      "Dự án chuyển vào Thùng rác sẽ hiện ở đây cho đến khi được khôi phục hoặc xóa vĩnh viễn.",
    icon: Trash2Icon,
  },
};

// The way from an empty workspace to a first result, as the project page offers it.
const FIRST_STEPS = [
  "Tạo dự án cho một đối tượng đánh giá",
  "Tải mã nguồn lên hoặc chọn gói npm, commit GitHub",
  "Tạo lượt quét và rà các đơn vị cảnh báo",
];

const EMPTY_FRAME = "flex-none rounded-xl border border-dashed bg-card py-14";

/** Paginated project table with its empty, out-of-range and error states. */
export function ProjectsList({
  page,
  onPageChange,
  state,
  selection,
  renderBadges,
  renderSource,
}: {
  page: number;
  onPageChange: (page: number) => void;
  /** Archived or trashed projects instead of those in use. */
  state?: Exclude<ProjectState, "active">;
  selection?: ProjectSelection;
  renderBadges?: (project: Project) => ReactNode;
  /** A column naming what each project holds (a slot the page fills). */
  renderSource?: (project: Project) => ReactNode;
}) {
  const projects = useProjects({ page, state });
  const data = projects.data;

  if (projects.isError) {
    return (
      <QueryError
        error={projects.error}
        onRetry={() => void projects.refetch()}
        retrying={projects.isFetching}
      />
    );
  }

  if (data?.total === 0 && state) {
    const empty = EMPTY_STATE[state];
    return (
      <Empty className={EMPTY_FRAME}>
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <empty.icon />
          </EmptyMedia>
          <EmptyTitle>{empty.title}</EmptyTitle>
          <EmptyDescription>{empty.description}</EmptyDescription>
        </EmptyHeader>
      </Empty>
    );
  }

  if (data?.total === 0) {
    return (
      <Empty className={EMPTY_FRAME}>
        <EmptyHeader className="max-w-md">
          <EmptyMedia
            variant="icon"
            className="size-12 rounded-xl bg-primary/10 text-primary [&_svg:not([class*='size-'])]:size-6"
          >
            <FolderKanbanIcon />
          </EmptyMedia>
          <EmptyTitle className="text-base">Chưa có dự án</EmptyTitle>
          <EmptyDescription>
            Đặt tên và mô tả phạm vi mã nguồn cần đánh giá để bắt đầu.
          </EmptyDescription>
        </EmptyHeader>
        <ol className="grid w-full max-w-2xl gap-2 text-left text-sm sm:grid-cols-3">
          {FIRST_STEPS.map((step, index) => (
            <li
              key={step}
              className="flex items-start gap-2.5 rounded-lg bg-muted/60 p-3"
            >
              <span
                aria-hidden
                className="flex size-5 shrink-0 items-center justify-center rounded-full bg-card text-xs font-semibold text-muted-foreground tabular-nums ring-1 ring-border"
              >
                {index + 1}
              </span>
              <span className="leading-snug text-muted-foreground">{step}</span>
            </li>
          ))}
        </ol>
        <EmptyContent>
          <CreateProjectDialog />
        </EmptyContent>
      </Empty>
    );
  }

  if (data && data.items.length === 0) {
    return (
      <Empty className={EMPTY_FRAME}>
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <SearchXIcon />
          </EmptyMedia>
          <EmptyTitle>Trang {page} không có dự án</EmptyTitle>
          <EmptyDescription>
            Danh sách chỉ có {data.total} dự án.
          </EmptyDescription>
        </EmptyHeader>
        <EmptyContent>
          <Button variant="outline" asChild>
            <Link to={paths.projects.path} search={{ page: 1, state }}>
              Về trang đầu
            </Link>
          </Button>
        </EmptyContent>
      </Empty>
    );
  }

  return (
    <TableFrame
      footer={
        data && (
          <PaginationBar
            page={page}
            pageSize={PROJECTS_PAGE_SIZE}
            total={data.total}
            disabled={projects.isFetching}
            onPageChange={onPageChange}
          />
        )
      }
    >
      <div aria-busy={projects.isFetching}>
        <ProjectsTable
          projects={data?.items ?? []}
          loading={projects.isPending}
          selection={selection}
          renderBadges={renderBadges}
          renderSource={renderSource}
        />
      </div>
    </TableFrame>
  );
}
