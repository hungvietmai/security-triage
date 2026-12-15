import { getRouteApi, useNavigate } from "@tanstack/react-router";
import { FilterBar } from "@/components/common/filter-bar";
import { PageHeader } from "@/components/common/page-header";
import { Skeleton } from "@/components/ui/skeleton";
import { paths } from "@/config/paths";
import { BulkActionsBar } from "@/features/data-management/components/bulk-actions-bar";
import {
  ProtectionBadge,
  StateBadge,
} from "@/features/data-management/components/lifecycle-badges";
import { StateFilter } from "@/features/data-management/components/state-filter";
import { useItemSelection } from "@/features/data-management/hooks/use-item-selection";
import type { DataAction } from "@/features/data-management/types";
import { projectLifecycle } from "@/features/data-management/utils/lifecycle";
import { useProjects } from "@/features/projects/api/get-projects";
import { CreateProjectDialog } from "@/features/projects/components/create-project-dialog";
import { ProjectsList } from "@/features/projects/components/projects-list";

const route = getRouteApi("/projects/");

type ListState = "active" | "archived" | "trashed";

// What a selection can do in each list: the API still refuses protected or busy records.
const BULK_ACTIONS: Record<ListState, DataAction[]> = {
  active: ["archive", "trash"],
  archived: ["unarchive", "trash"],
  trashed: ["restore", "purge"],
};

// What each list holds, said beside the filter.
const STATE_NOTES: Record<ListState, string> = {
  active: "Dự án đang dùng, có mặt trong danh sách và số liệu tổng quan.",
  archived:
    "Dự án đã lưu trữ: ẩn khỏi danh sách và số liệu mặc định, dữ liệu giữ nguyên.",
  trashed:
    "Dự án trong Thùng rác: ẩn ở mọi nơi cho đến khi được khôi phục hoặc xóa vĩnh viễn.",
};

export function ProjectsRoute() {
  const { page, state } = route.useSearch();
  const navigate = useNavigate();
  const selection = useItemSelection();
  const list: ListState = state ?? "active";
  // Same query as the table below (one request): the count beside the filter.
  const projects = useProjects({ page, state });
  const total = projects.data?.total;

  return (
    <>
      <PageHeader
        eyebrow="Không gian làm việc"
        title="Dự án"
        description="Mỗi dự án gom các bản mã nguồn, lượt quét và kết quả thẩm định của một đối tượng đánh giá."
        actions={<CreateProjectDialog />}
      />
      <FilterBar
        className="lg:items-center"
        // Nothing when the list failed: the error and its retry are below.
        end={
          projects.isPending ? (
            <Skeleton className="h-5 w-20" />
          ) : (
            total !== undefined && (
              <span className="text-sm text-muted-foreground tabular-nums">
                <span className="font-semibold text-foreground">
                  {total.toLocaleString("vi-VN")}
                </span>{" "}
                dự án
              </span>
            )
          )
        }
      >
        <StateFilter
          value={list}
          onChange={(next) => {
            selection.clear();
            void navigate({
              to: paths.projects.path,
              search: {
                page: 1,
                state: next === "active" ? undefined : next,
              },
            });
          }}
        />
        <p className="min-w-0 flex-1 basis-64 text-sm text-muted-foreground">
          {STATE_NOTES[list]}
        </p>
      </FilterBar>
      <BulkActionsBar
        items={selection.items}
        actions={BULK_ACTIONS[list]}
        protectedCount={selection.protectedCount}
        onClear={selection.clear}
      />
      <ProjectsList
        page={page}
        state={state}
        onPageChange={(next) =>
          void navigate({
            to: paths.projects.path,
            search: { page: next, state },
          })
        }
        selection={{
          selected: selection.ids,
          onToggle: (project, checked) =>
            selection.toggle(
              {
                kind: "project",
                id: project.id,
                label: project.name,
                protected: project.protection !== null,
              },
              checked,
            ),
        }}
        renderBadges={(project) => {
          const lifecycle = projectLifecycle(project);
          return (
            <>
              <StateBadge lifecycle={lifecycle} />
              <ProtectionBadge lifecycle={lifecycle} />
            </>
          );
        }}
      />
    </>
  );
}
