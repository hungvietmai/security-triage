import { getRouteApi } from "@tanstack/react-router";
import { FolderKanbanIcon, RotateCwIcon, XIcon } from "lucide-react";
import { PageHeader } from "@/components/common/page-header";
import { Button } from "@/components/ui/button";
import { useProject } from "@/features/projects/api/get-project";
import { AggregateUnitsFilterBar } from "@/features/scans/components/aggregate-units-filters";
import { AggregateUnitsSummary } from "@/features/scans/components/aggregate-units-summary";
import { AggregateUnitsTable } from "@/features/scans/components/aggregate-units-table";
import { useOverview } from "@/features/scans/api/get-overview";
import { ProfileFilter } from "@/features/scans/components/profile-filter";
import { UnknownProfileNotice } from "@/features/scans/components/unknown-profile-notice";
import {
  isUnknownProfileError,
  profileChoice,
  profileFilterNote,
  statisticsFilter,
} from "@/features/scans/utils/profiles";
import { isApiError } from "@/lib/api-client";

const route = getRouteApi("/findings");

/** The project the list is limited to, as a removable chip (it comes from a project's link). */
function ProjectFilter({
  projectId,
  onClear,
}: {
  projectId: string;
  onClear: () => void;
}) {
  const project = useProject({ projectId });
  // Only a 404 means the project does not exist; any other failure says what went wrong.
  const failed = project.isError && !isApiError(project.error, 404);
  return (
    <div className="flex flex-wrap items-center gap-2 rounded-xl bg-accent/60 px-3 py-2 text-sm ring-1 ring-primary/20 sm:px-4">
      <span className="inline-flex min-w-0 flex-wrap items-center gap-x-1.5">
        <FolderKanbanIcon
          aria-hidden
          className="size-4 shrink-0 text-primary"
        />
        Chỉ dự án:{" "}
        <span className="font-medium break-words">
          {project.data?.name ??
            (!project.isError
              ? "…"
              : failed
                ? `không tải được tên dự án (${project.error.message})`
                : "không tìm thấy dự án")}
        </span>
      </span>
      {failed && (
        <Button
          variant="outline"
          size="sm"
          disabled={project.isFetching}
          onClick={() => void project.refetch()}
        >
          <RotateCwIcon data-icon="inline-start" />
          Thử lại
        </Button>
      )}
      <Button variant="ghost" size="sm" className="ml-auto" onClick={onClear}>
        <XIcon data-icon="inline-start" />
        Bỏ lọc dự án
      </Button>
    </div>
  );
}

export function FindingsRoute() {
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const { page, project, profile, research, ...filters } = search;
  const choice = profileChoice(profile);
  // Any filter change starts again from the first page.
  const update = (next: Partial<typeof search>) =>
    void navigate({ search: { ...search, page: 1, ...next } });
  // The summary's own request (same key, one fetch): a configuration the API does not know is said
  // once, with the way back, instead of an error and a retry in the summary and the list each.
  const overview = useOverview({
    ...statisticsFilter({
      profile: choice,
      research: research ?? false,
      scope: filters.scope,
    }),
    projectId: project,
  });
  const unknown = isUnknownProfileError(overview.error);
  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Phân tích"
        title="Cảnh báo"
        description="Đơn vị cảnh báo của các lượt quét có kết quả, gộp theo vị trí trong từng lượt quét. Mức ưu tiên là thứ tự rà, không phải nhãn đúng hay sai; mở một mục để xem bằng chứng và ghi kết luận."
      />
      <ProfileFilter
        value={choice}
        showResearch={research ?? false}
        projectId={project}
        onChange={(next) =>
          update({
            ...next,
            research: (next.research ?? research) || undefined,
          })
        }
        description={profileFilterNote(choice, research ?? false)}
        unknown={unknown}
      />
      {project && (
        <ProjectFilter
          projectId={project}
          onClear={() => update({ project: undefined })}
        />
      )}
      {unknown ? (
        <UnknownProfileNotice
          profile={choice}
          onReset={() => update({ profile: undefined })}
        />
      ) : (
        <>
          <AggregateUnitsSummary
            scope={filters.scope}
            projectId={project}
            profile={choice}
            research={research}
          />
          <AggregateUnitsFilterBar
            value={filters}
            onChange={update}
            showScope={research ?? false}
          />
          <AggregateUnitsTable
            filters={filters}
            projectId={project}
            profile={choice}
            research={research}
            page={page}
            onPageChange={(next) =>
              void navigate({ search: { ...search, page: next } })
            }
          />
        </>
      )}
    </div>
  );
}
