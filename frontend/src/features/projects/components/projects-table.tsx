import { Link } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { Checkbox } from "@/components/ui/checkbox";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { paths } from "@/config/paths";
import type { Project } from "@/features/projects/types";
import { formatDateTime, formatRelative, shortId } from "@/utils/format";

/** Row selection for actions over several projects (the page composes them). */
export interface ProjectSelection {
  selected: ReadonlySet<string>;
  onToggle: (project: Project, checked: boolean) => void;
}

function SkeletonRow({ selectable }: { selectable: boolean }) {
  return (
    <TableRow>
      {selectable && <TableCell />}
      <TableCell>
        <Skeleton className="h-4 w-40" />
      </TableCell>
      <TableCell className="hidden md:table-cell">
        <Skeleton className="h-4 w-64" />
      </TableCell>
      <TableCell className="hidden sm:table-cell">
        <Skeleton className="h-4 w-16" />
      </TableCell>
      <TableCell>
        <Skeleton className="ml-auto h-4 w-20" />
      </TableCell>
    </TableRow>
  );
}

function ProjectRow({
  project,
  selection,
  badges,
}: {
  project: Project;
  selection?: ProjectSelection;
  badges?: ReactNode;
}) {
  return (
    <TableRow>
      {selection && (
        <TableCell className="w-10">
          <Checkbox
            aria-label={`Chọn dự án ${project.name}`}
            checked={selection.selected.has(project.id)}
            onCheckedChange={(checked) =>
              selection.onToggle(project, checked === true)
            }
          />
        </TableCell>
      )}
      <TableCell className="max-w-0 font-medium">
        <Link
          to={paths.project.path}
          params={{ projectId: project.id }}
          className="block truncate hover:underline"
        >
          {project.name}
        </Link>
        {badges && <div className="flex flex-wrap gap-1 pt-1">{badges}</div>}
      </TableCell>
      <TableCell className="hidden max-w-0 truncate text-muted-foreground md:table-cell">
        {project.description || "—"}
      </TableCell>
      <TableCell className="hidden font-mono text-xs text-muted-foreground sm:table-cell">
        {shortId(project.id)}
      </TableCell>
      <TableCell className="text-right text-muted-foreground">
        <Tooltip>
          <TooltipTrigger asChild>
            <time dateTime={project.created_at}>
              {formatRelative(project.created_at)}
            </time>
          </TooltipTrigger>
          <TooltipContent>{formatDateTime(project.created_at)}</TooltipContent>
        </Tooltip>
      </TableCell>
    </TableRow>
  );
}

export function ProjectsTable({
  projects,
  loading = false,
  selection,
  renderBadges,
}: {
  projects: Project[];
  loading?: boolean;
  /** Adds a checkbox column. */
  selection?: ProjectSelection;
  /** State and protection badges under the name (a slot the page fills). */
  renderBadges?: (project: Project) => ReactNode;
}) {
  const allSelected =
    projects.length > 0 &&
    projects.every((project) => selection?.selected.has(project.id));
  return (
    <Table className="[&_td:first-child]:pl-4 [&_td:last-child]:pr-4 [&_th:first-child]:pl-4 [&_th:last-child]:pr-4">
      <TableHeader>
        <TableRow>
          {selection && (
            <TableHead className="w-10">
              <Checkbox
                aria-label="Chọn mọi dự án trên trang"
                checked={allSelected}
                onCheckedChange={(checked) =>
                  projects.forEach((project) =>
                    selection.onToggle(project, checked === true),
                  )
                }
              />
            </TableHead>
          )}
          <TableHead className="md:w-[40%]">Tên dự án</TableHead>
          <TableHead className="hidden md:table-cell">Mô tả</TableHead>
          <TableHead className="hidden w-28 sm:table-cell">Mã</TableHead>
          <TableHead className="w-36 text-right">Ngày tạo</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {loading
          ? Array.from({ length: 5 }, (_, index) => (
              <SkeletonRow key={index} selectable={Boolean(selection)} />
            ))
          : projects.map((project) => (
              <ProjectRow
                key={project.id}
                project={project}
                selection={selection}
                badges={renderBadges?.(project)}
              />
            ))}
      </TableBody>
    </Table>
  );
}
