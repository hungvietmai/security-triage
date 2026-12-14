import { getRouteApi } from "@tanstack/react-router";
import { RotateCwIcon, XIcon } from "lucide-react";
import { PageHeader } from "@/components/common/page-header";
import { Button } from "@/components/ui/button";
import { useProject } from "@/features/projects/api/get-project";
import { AggregateUnitsFilterBar } from "@/features/scans/components/aggregate-units-filters";
import { AggregateUnitsSummary } from "@/features/scans/components/aggregate-units-summary";
import { AggregateUnitsTable } from "@/features/scans/components/aggregate-units-table";
import { isApiError } from "@/lib/api-client";

const route = getRouteApi("/findings");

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
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <span>
        Chỉ dự án:{" "}
        <span className="font-medium">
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
      <Button variant="ghost" size="sm" onClick={onClear}>
        <XIcon data-icon="inline-start" />
        Bỏ lọc dự án
      </Button>
    </div>
  );
}

export function FindingsRoute() {
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const { page, project, ...filters } = search;
  // Any filter change starts again from the first page.
  const update = (next: Partial<typeof search>) =>
    void navigate({ search: { ...search, page: 1, ...next } });
  return (
    <div className="space-y-6">
      <PageHeader
        title="Cảnh báo"
        description="Mục cảnh báo của các lượt quét có kết quả, gộp theo vị trí. Mức ưu tiên là thứ tự rà, không phải nhãn đúng hay sai; mở một mục để xem bằng chứng và ghi kết luận."
      />
      {project && (
        <ProjectFilter
          projectId={project}
          onClear={() => update({ project: undefined })}
        />
      )}
      <AggregateUnitsSummary scope={filters.scope} projectId={project} />
      <AggregateUnitsFilterBar value={filters} onChange={update} />
      <AggregateUnitsTable
        filters={filters}
        projectId={project}
        page={page}
        onPageChange={(next) =>
          void navigate({ search: { ...search, page: next } })
        }
      />
    </div>
  );
}
