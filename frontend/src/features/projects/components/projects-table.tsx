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

function SkeletonRow({
  selectable,
  withSource,
}: {
  selectable: boolean;
  withSource: boolean;
}) {
  return (
    <TableRow>
      {selectable && <TableCell />}
      <TableCell>
        <Skeleton className="h-4 w-48 max-w-full" />
        <Skeleton className="mt-2 h-3 w-72 max-w-full" />
      </TableCell>
      {withSource && (
        <TableCell className="hidden lg:table-cell">
          <Skeleton className="h-4 w-40 max-w-full" />
        </TableCell>
      )}
      <TableCell className="hidden xl:table-cell">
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
  source,
  withSource,
}: {
  project: Project;
  selection?: ProjectSelection;
  badges?: ReactNode;
  source?: ReactNode;
  withSource: boolean;
}) {
  const selected = selection?.selected.has(project.id) ?? false;
  return (
    <TableRow data-state={selected ? "selected" : undefined}>
      {selection && (
        <TableCell className="w-10 align-top">
          <Checkbox
            className="mt-0.5"
            aria-label={`Chọn dự án ${project.name}`}
            checked={selected}
            onCheckedChange={(checked) =>
              selection.onToggle(project, checked === true)
            }
          />
        </TableCell>
      )}
      <TableCell className="max-w-0 align-top whitespace-normal">
        <Link
          to={paths.project.path}
          params={{ projectId: project.id }}
          className="line-clamp-2 font-medium break-words text-foreground underline-offset-2 hover:text-primary hover:underline"
        >
          {project.name}
        </Link>
        {project.description && (
          <p
            className="mt-0.5 line-clamp-2 text-xs leading-relaxed text-muted-foreground sm:line-clamp-1"
            title={project.description}
          >
            {project.description}
          </p>
        )}
        {badges && (
          // The slot may render nothing (a project in use, unprotected).
          <div className="flex flex-wrap gap-1 pt-1.5 empty:hidden">
            {badges}
          </div>
        )}
      </TableCell>
      {withSource && (
        <TableCell className="hidden max-w-0 align-top whitespace-normal lg:table-cell">
          {source}
        </TableCell>
      )}
      <TableCell className="hidden align-top font-mono text-xs leading-5 text-muted-foreground xl:table-cell">
        {shortId(project.id)}
      </TableCell>
      <TableCell className="text-right align-top text-muted-foreground">
        <Tooltip>
          <TooltipTrigger asChild>
            <time
              dateTime={project.created_at}
              className="text-sm whitespace-nowrap tabular-nums"
            >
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
  renderSource,
}: {
  projects: Project[];
  loading?: boolean;
  /** Adds a checkbox column. */
  selection?: ProjectSelection;
  /** State and protection badges under the name (a slot the page fills). */
  renderBadges?: (project: Project) => ReactNode;
  /** What the project holds (its newest source snapshot): a column the page fills. */
  renderSource?: (project: Project) => ReactNode;
}) {
  const withSource = Boolean(renderSource);
  const allSelected =
    projects.length > 0 &&
    projects.every((project) => selection?.selected.has(project.id));
  return (
    <Table className="table-fixed [&_td:first-child]:pl-4 sm:[&_td:first-child]:pl-5 [&_td:last-child]:pr-4 sm:[&_td:last-child]:pr-5 [&_th:first-child]:pl-4 sm:[&_th:first-child]:pl-5 [&_th:last-child]:pr-4 sm:[&_th:last-child]:pr-5">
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
          <TableHead>
            Tên dự án{" "}
            <span className="font-normal text-muted-foreground/80">
              · Mô tả
            </span>
          </TableHead>
          {withSource && (
            <TableHead className="hidden w-[32%] lg:table-cell">
              Mã nguồn mới nhất
            </TableHead>
          )}
          <TableHead className="hidden w-24 xl:table-cell">Mã</TableHead>
          <TableHead className="w-28 text-right sm:w-32">Ngày tạo</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {loading
          ? Array.from({ length: 5 }, (_, index) => (
              <SkeletonRow
                key={index}
                selectable={Boolean(selection)}
                withSource={withSource}
              />
            ))
          : projects.map((project) => (
              <ProjectRow
                key={project.id}
                project={project}
                selection={selection}
                badges={renderBadges?.(project)}
                source={renderSource?.(project)}
                withSource={withSource}
              />
            ))}
      </TableBody>
    </Table>
  );
}
