import { getRouteApi, useNavigate } from "@tanstack/react-router";
import { PageHeader } from "@/components/common/page-header";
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
import { CreateProjectDialog } from "@/features/projects/components/create-project-dialog";
import { ProjectsList } from "@/features/projects/components/projects-list";

const route = getRouteApi("/projects/");

// What a selection can do in each list: the API still refuses protected or busy records.
const BULK_ACTIONS: Record<"active" | "archived" | "trashed", DataAction[]> = {
  active: ["archive", "trash"],
  archived: ["unarchive", "trash"],
  trashed: ["restore", "purge"],
};

export function ProjectsRoute() {
  const { page, state } = route.useSearch();
  const navigate = useNavigate();
  const selection = useItemSelection();

  return (
    <>
      <PageHeader
        title="Dự án"
        description="Mỗi dự án gom các bản mã nguồn, lượt quét và kết quả thẩm định của một đối tượng đánh giá."
        actions={<CreateProjectDialog />}
      />
      <StateFilter
        value={state ?? "active"}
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
      <BulkActionsBar
        items={selection.items}
        actions={BULK_ACTIONS[state ?? "active"]}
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
