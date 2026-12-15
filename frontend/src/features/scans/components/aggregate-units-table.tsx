import { Link } from "@tanstack/react-router";
import { InfoIcon, SearchXIcon } from "lucide-react";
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
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { paths } from "@/config/paths";
import { useAggregateUnits } from "@/features/scans/api/get-aggregate-units";
import { TierBadge } from "@/features/scans/components/tier-badge";
import { VerdictBadge } from "@/features/scans/components/verdict-badge";
import {
  AGGREGATE_UNITS_PAGE_SIZE,
  FAMILIES,
  SCAN_STATUSES,
  VERDICT_COLUMN,
  VERDICTS,
  type AggregateUnit,
  type AggregateUnitsFilters,
} from "@/features/scans/types";
import {
  bucketLabel,
  bucketOf,
  toolNames,
} from "@/features/scans/utils/reviews";
import {
  ALL_PROFILES,
  isUnknownProfileError,
  STANDARD_PROFILES,
  statisticsFilter,
} from "@/features/scans/utils/profiles";
import { describeSource, profileLabel } from "@/features/scans/utils/scan-list";
import { cn } from "@/lib/utils";
import { formatDateTime } from "@/utils/format";

function location(unit: AggregateUnit) {
  return `${unit.path ?? "Không rõ file"}:${unit.start_line ?? "—"}`;
}

function SourceCell({ unit }: { unit: AggregateUnit }) {
  const source = describeSource(unit.scan.snapshot);
  const profile = unit.scan.profile
    ? (profileLabel(unit.scan.profile)?.short ?? unit.scan.profile)
    : "Không rõ chế độ";
  return (
    <div className="max-w-48 space-y-0.5">
      <p
        className="truncate font-mono text-xs text-foreground/85"
        title={source.title}
      >
        {source.text}
      </p>
      <p className="truncate text-xs text-muted-foreground">
        {profile} · {formatDateTime(unit.scan.created_at)}
        {/* A partial scan's list holds only what its completed steps found. */}
        {unit.scan.status === "partial" && ` · ${SCAN_STATUSES.partial}`}
      </p>
    </div>
  );
}

function VerdictCell({ unit }: { unit: AggregateUnit }) {
  const current = unit.current_verdict;
  return (
    <span
      title={
        current
          ? `${VERDICTS[current.verdict]} · ${current.reviewer ?? "không ghi tên"} · ${formatDateTime(current.created_at)}`
          : undefined
      }
    >
      <VerdictBadge verdict={current?.verdict} />
    </span>
  );
}

/** A list that is still loading: the frame of the table, so the page does not jump. */
function LoadingFrame() {
  return (
    <TableFrame className="contain-inline-size">
      <div className="space-y-3 p-4">
        <p role="status" className="text-sm text-muted-foreground">
          Đang tải danh sách mục…
        </p>
        {Array.from({ length: 5 }, (_, index) => (
          <Skeleton key={index} className="h-9 w-full" />
        ))}
      </div>
    </TableFrame>
  );
}

/**
 * Units of many scans' results. Each row opens the unit's sheet on its own scan page, where the
 * evidence and the review form are. The verdict column is the reviewer's, apart from the lists.
 */
export function AggregateUnitsTable({
  filters,
  projectId,
  profile,
  research = false,
  page,
  onPageChange,
  showProject = true,
}: {
  filters: AggregateUnitsFilters;
  projectId?: string;
  /** A profile, or ALL_PROFILES. */
  profile: string;
  research?: boolean;
  page: number;
  onPageChange: (page: number) => void;
  showProject?: boolean;
}) {
  const { profiles, scope } = statisticsFilter({
    profile,
    research,
    scope: filters.scope,
  });
  const query = useAggregateUnits({
    params: {
      ...filters,
      scope,
      project_id: projectId,
      profile: profiles,
      limit: AGGREGATE_UNITS_PAGE_SIZE,
      offset: (page - 1) * AGGREGATE_UNITS_PAGE_SIZE,
    },
  });
  if (query.isPending) return <LoadingFrame />;
  // An unknown configuration is said once by the page, whichever request answers first.
  if (isUnknownProfileError(query.error)) return null;
  if (query.isError)
    return (
      <QueryError
        error={query.error}
        onRetry={() => void query.refetch()}
        retrying={query.isFetching}
      />
    );
  const data = query.data;
  // A page past the end (an old link, a list that shrank) is not an empty list.
  const pastEnd = data.items.length === 0 && data.total > 0;
  return (
    <div className="space-y-3">
      {profile === ALL_PROFILES && (
        <p className="flex gap-2 text-sm leading-relaxed text-muted-foreground">
          <InfoIcon aria-hidden className="mt-0.5 size-4 shrink-0" />
          <span>
            {research
              ? "Danh sách gồm đơn vị cảnh báo của mọi cấu hình, kể cả cấu hình nghiên cứu, thử nghiệm và lượt quét không ghi cấu hình"
              : `Danh sách gồm đơn vị cảnh báo của các cấu hình chuẩn (${Object.keys(STANDARD_PROFILES).join(", ")})`}
            : một vị trí mã được nhiều cấu hình quét xuất hiện một lần cho mỗi
            cấu hình, nên tổng số mục không phải số vị trí lỗi duy nhất.
          </span>
        </p>
      )}
      {pastEnd ? (
        <Empty className="flex-none border border-dashed bg-card/50 py-10">
          <EmptyHeader className="max-w-md">
            <EmptyDescription>
              Trang này không có mục; danh sách khớp bộ lọc có {data.total} mục.
            </EmptyDescription>
          </EmptyHeader>
          <EmptyContent>
            <Button variant="outline" size="sm" onClick={() => onPageChange(1)}>
              Về trang đầu
            </Button>
          </EmptyContent>
        </Empty>
      ) : data.items.length === 0 ? (
        <Empty className="flex-none border border-dashed bg-card/50 py-10">
          <EmptyHeader className="max-w-lg">
            <EmptyMedia variant="icon" className="size-10 rounded-xl">
              <SearchXIcon />
            </EmptyMedia>
            <EmptyTitle>Không có mục nào khớp bộ lọc</EmptyTitle>
            <EmptyDescription>
              Danh sách chỉ gồm mục của các lượt quét có kết quả trong cấu hình
              và phạm vi đã chọn. Không có mục không có nghĩa là mã nguồn an
              toàn: công cụ có thể bỏ sót, và lượt quét chưa xong hoặc thất bại
              không được tính.
            </EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : (
        <TableFrame
          className="contain-inline-size"
          footer={
            <PaginationBar
              page={page}
              pageSize={data.limit}
              total={data.total}
              disabled={query.isFetching}
              onPageChange={onPageChange}
            />
          }
        >
          <div
            aria-busy={query.isFetching}
            className={cn(
              "transition-opacity",
              query.isPlaceholderData && "opacity-60",
            )}
          >
            <Table
              aria-label="Mục cảnh báo"
              className="[&_td:first-child]:pl-4 [&_td:last-child]:pr-4 [&_th:first-child]:pl-4 [&_th:last-child]:pr-4"
            >
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  {showProject && (
                    <TableHead className="hidden md:table-cell">
                      Dự án
                    </TableHead>
                  )}
                  <TableHead className="hidden md:table-cell">Nguồn</TableHead>
                  <TableHead>Vị trí</TableHead>
                  <TableHead>Nhóm/CWE</TableHead>
                  <TableHead>Mức</TableHead>
                  <TableHead>Danh sách</TableHead>
                  <TableHead className="hidden xl:table-cell">
                    Công cụ
                  </TableHead>
                  <TableHead>{VERDICT_COLUMN}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.items.map((unit) => (
                  <TableRow key={`${unit.scan.id}/${unit.id}`}>
                    {showProject && (
                      <TableCell className="hidden max-w-36 md:table-cell">
                        <Link
                          to={paths.project.path}
                          params={{ projectId: unit.scan.project_id }}
                          search={{
                            tab: "findings",
                            profile,
                            research: research || undefined,
                          }}
                          title={unit.scan.project_name}
                          className="block truncate underline-offset-4 hover:underline"
                        >
                          {unit.scan.project_name}
                        </Link>
                      </TableCell>
                    )}
                    <TableCell className="hidden md:table-cell">
                      <SourceCell unit={unit} />
                    </TableCell>
                    <TableCell className="min-w-44 whitespace-normal">
                      <Link
                        to={paths.scan.path}
                        params={{ scanId: unit.scan.id }}
                        search={{ unit: unit.id }}
                        aria-label={`Mở mục ${location(unit)}`}
                        className="block max-w-72 font-mono text-xs break-all text-primary underline-offset-4 hover:underline"
                      >
                        {location(unit)}
                      </Link>
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <span
                        className="font-medium"
                        title={
                          unit.analysis_family
                            ? FAMILIES[unit.analysis_family]
                            : "Chưa ghi nhận nhóm"
                        }
                      >
                        {unit.cwe ??
                          (unit.analysis_family
                            ? FAMILIES[unit.analysis_family]
                            : "—")}
                      </span>
                    </TableCell>
                    <TableCell>
                      <TierBadge tier={unit.priority} />
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      {bucketLabel(bucketOf(unit))}
                    </TableCell>
                    <TableCell className="hidden max-w-32 min-w-20 text-xs whitespace-normal text-muted-foreground xl:table-cell">
                      {toolNames(unit.tools) || "—"}
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <VerdictCell unit={unit} />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </TableFrame>
      )}
    </div>
  );
}
