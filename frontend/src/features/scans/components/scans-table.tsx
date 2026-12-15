import { Link } from "@tanstack/react-router";
import { RotateCcwIcon } from "lucide-react";
import type { ReactNode } from "react";
import { ToneBadge } from "@/components/common/tone-badge";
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
import { ScanStatusBadge } from "@/features/scans/components/scan-status-badge";
import { VERDICT_COLUMN, type ScanListItem } from "@/features/scans/types";
import { describeSource, profileLabel } from "@/features/scans/utils/scan-list";
import { cn } from "@/lib/utils";
import { formatDateTime, formatRelative } from "@/utils/format";

const NO_RESULT_TOOLTIP = "Lượt quét không có kết quả";
const VERDICTS_TOOLTIP =
  "Số mục của danh sách rà chính đã có kết luận của người rà; đây là kết luận của người, không phải kết quả phân tích.";

const COUNT_LABELS = [
  ["review", "Rà", "Mục ở danh sách rà chính"],
  ["reference", "Tham khảo", "Mục ở danh sách tham khảo (vẫn được giữ lại)"],
  ["filtered", "Đã lọc", "Mục bị lọc theo bằng chứng (vẫn xem lại được)"],
  [
    "out_of_scope",
    "Ngoài PV",
    "Mục nằm ngoài phạm vi rà đã khai báo (không phải đã lọc)",
  ],
] as const;

// Each explanation is also in the cell as screen-reader text, so it does not depend on hovering;
// no tab stop per cell, which would add several to every row.
function Dash({ tooltip }: { tooltip: string }) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span className="text-muted-foreground">
          <span aria-hidden>—</span>
          <span className="sr-only">{tooltip}</span>
        </span>
      </TooltipTrigger>
      <TooltipContent>{tooltip}</TooltipContent>
    </Tooltip>
  );
}

function CountsCell({ counts }: { counts: ScanListItem["counts"] }) {
  if (!counts) return <Dash tooltip={NO_RESULT_TOOLTIP} />;
  return (
    <dl className="grid auto-cols-max grid-flow-col gap-x-3 text-xs whitespace-nowrap">
      {COUNT_LABELS.map(([key, label, tooltip]) => (
        <Tooltip key={key}>
          <TooltipTrigger asChild>
            <div className="flex flex-col gap-0.5" data-count={key}>
              <dt className="text-[11px] text-muted-foreground">
                {label}
                <span className="sr-only"> ({tooltip})</span>
              </dt>
              <dd
                className={cn(
                  "text-sm leading-none tabular-nums",
                  key === "review"
                    ? "font-semibold"
                    : counts[key] === 0
                      ? "text-muted-foreground"
                      : "font-medium",
                )}
              >
                {counts[key]}
              </dd>
            </div>
          </TooltipTrigger>
          <TooltipContent>{tooltip}</TooltipContent>
        </Tooltip>
      ))}
    </dl>
  );
}

// A reviewer's verdict is a person's conclusion; it is shown apart from the analysis counts.
function VerdictsCell({ scan }: { scan: ScanListItem }) {
  if (!scan.verdicts || !scan.counts) {
    return <Dash tooltip={NO_RESULT_TOOLTIP} />;
  }
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span className="text-xs whitespace-nowrap text-muted-foreground tabular-nums">
          {scan.verdicts.reviewed_on_review_list}/{scan.counts.review} mục rà
          chính
          <span className="sr-only">. {VERDICTS_TOOLTIP}</span>
        </span>
      </TooltipTrigger>
      <TooltipContent>{VERDICTS_TOOLTIP}</TooltipContent>
    </Tooltip>
  );
}

/** Row selection for actions over several scans (the page composes them). */
export interface ScanSelection {
  selected: ReadonlySet<string>;
  onToggle: (scan: ScanListItem, checked: boolean) => void;
}

function SkeletonRow({
  showProject,
  selectable,
}: {
  showProject: boolean;
  selectable: boolean;
}) {
  return (
    <TableRow>
      {selectable && <TableCell />}
      <TableCell>
        <Skeleton className="h-4 w-24" />
      </TableCell>
      {showProject && (
        <TableCell className="hidden md:table-cell">
          <Skeleton className="h-4 w-28" />
        </TableCell>
      )}
      <TableCell>
        <Skeleton className="h-4 w-40" />
      </TableCell>
      <TableCell className="hidden lg:table-cell">
        <Skeleton className="h-4 w-24" />
      </TableCell>
      <TableCell>
        <Skeleton className="h-6 w-20" />
      </TableCell>
      <TableCell className="hidden md:table-cell">
        <Skeleton className="h-6 w-44" />
      </TableCell>
      <TableCell className="hidden lg:table-cell">
        <Skeleton className="h-4 w-24" />
      </TableCell>
    </TableRow>
  );
}

function ScanRow({
  scan,
  showProject,
  selection,
  badges,
}: {
  scan: ScanListItem;
  showProject: boolean;
  selection?: ScanSelection;
  badges?: ReactNode;
}) {
  const source = describeSource(scan.snapshot);
  const profile = scan.profile ? profileLabel(scan.profile) : null;
  const selected = selection?.selected.has(scan.id) ?? false;
  return (
    <TableRow data-state={selected ? "selected" : undefined}>
      {selection && (
        <TableCell className="w-10">
          <Checkbox
            aria-label={`Chọn lượt quét ${scan.id.slice(0, 8)}`}
            checked={selected}
            onCheckedChange={(checked) =>
              selection.onToggle(scan, checked === true)
            }
          />
        </TableCell>
      )}
      <TableCell className="whitespace-nowrap">
        <Tooltip>
          <TooltipTrigger asChild>
            <Link
              to={paths.scan.path}
              params={{ scanId: scan.id }}
              className="font-medium underline-offset-4 hover:text-primary hover:underline"
            >
              {/* The visible text is the time only: name the link for screen readers. */}
              <span className="sr-only">
                Mở lượt quét của {scan.project_name} tạo{" "}
              </span>
              <time dateTime={scan.created_at}>
                {formatRelative(scan.created_at)}
              </time>
            </Link>
          </TooltipTrigger>
          <TooltipContent>{formatDateTime(scan.created_at)}</TooltipContent>
        </Tooltip>
        {scan.retry_of && (
          <div className="mt-0.5 flex items-center gap-1 text-xs text-muted-foreground">
            <RotateCcwIcon aria-hidden className="size-3" />
            Quét lại
          </div>
        )}
        {badges && <div className="flex flex-wrap gap-1 pt-1.5">{badges}</div>}
      </TableCell>
      {showProject && (
        <TableCell className="hidden max-w-44 md:table-cell">
          <Link
            to={paths.project.path}
            params={{ projectId: scan.project_id }}
            className="block truncate underline-offset-4 hover:underline"
            title={scan.project_name}
          >
            {scan.project_name}
          </Link>
        </TableCell>
      )}
      <TableCell className="max-w-48">
        <div className="flex items-center gap-2">
          <span
            className="truncate font-mono text-xs text-foreground/85"
            title={source.title}
            data-testid="scan-source"
          >
            {source.text}
          </span>
          {source.upload && (
            <ToneBadge tone="neutral" dot={false} className="h-5 px-1.5">
              Tải lên
            </ToneBadge>
          )}
        </div>
      </TableCell>
      <TableCell className="hidden max-w-40 lg:table-cell">
        {!scan.profile ? (
          <span className="text-muted-foreground">—</span>
        ) : profile ? (
          <Tooltip>
            <TooltipTrigger asChild>
              <div className="space-y-0.5">
                <div className="truncate text-sm">{profile.short}</div>
                <div className="truncate font-mono text-[11px] text-muted-foreground">
                  {scan.profile}
                </div>
              </div>
            </TooltipTrigger>
            <TooltipContent className="max-w-sm">{profile.full}</TooltipContent>
          </Tooltip>
        ) : (
          <span className="block truncate font-mono text-xs">
            {scan.profile}
          </span>
        )}
      </TableCell>
      <TableCell>
        <ScanStatusBadge status={scan.status} />
      </TableCell>
      <TableCell className="hidden md:table-cell">
        <CountsCell counts={scan.counts} />
      </TableCell>
      <TableCell className="hidden lg:table-cell">
        <VerdictsCell scan={scan} />
      </TableCell>
    </TableRow>
  );
}

/**
 * Scan list shared by the system-wide page and a project's tab. It is the bare table: the list
 * (`ScansList`) frames it and adds the pager.
 */
export function ScansTable({
  scans,
  loading = false,
  showProject = true,
  selection,
  renderBadges,
}: {
  scans: ScanListItem[];
  loading?: boolean;
  /** Hidden in a project's own tab, where every row has the same project. */
  showProject?: boolean;
  /** Adds a checkbox column. */
  selection?: ScanSelection;
  /** State and protection badges under the time (a slot the page fills). */
  renderBadges?: (scan: ScanListItem) => ReactNode;
}) {
  const allSelected =
    scans.length > 0 && scans.every((scan) => selection?.selected.has(scan.id));
  return (
    <Table className="[&_td:first-child]:pl-4 [&_td:last-child]:pr-4 [&_th:first-child]:pl-4 [&_th:last-child]:pr-4">
      <TableHeader>
        <TableRow className="hover:bg-transparent">
          {selection && (
            <TableHead className="w-10">
              <Checkbox
                aria-label="Chọn mọi lượt quét trên trang"
                checked={allSelected}
                onCheckedChange={(checked) =>
                  scans.forEach((scan) =>
                    selection.onToggle(scan, checked === true),
                  )
                }
              />
            </TableHead>
          )}
          <TableHead>Thời gian tạo</TableHead>
          {showProject && (
            <TableHead className="hidden md:table-cell">Dự án</TableHead>
          )}
          <TableHead>Nguồn</TableHead>
          <TableHead className="hidden lg:table-cell">Chế độ</TableHead>
          <TableHead>Trạng thái</TableHead>
          <TableHead className="hidden md:table-cell">Kết quả</TableHead>
          <TableHead className="hidden lg:table-cell">
            {VERDICT_COLUMN}
          </TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {loading
          ? Array.from({ length: 5 }, (_, index) => (
              <SkeletonRow
                key={index}
                showProject={showProject}
                selectable={Boolean(selection)}
              />
            ))
          : scans.map((scan) => (
              <ScanRow
                key={scan.id}
                scan={scan}
                showProject={showProject}
                selection={selection}
                badges={renderBadges?.(scan)}
              />
            ))}
      </TableBody>
    </Table>
  );
}
