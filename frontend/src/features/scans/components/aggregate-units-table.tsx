import { Link } from "@tanstack/react-router";
import { SearchXIcon } from "lucide-react";
import { PaginationBar } from "@/components/common/pagination-bar";
import { QueryError } from "@/components/common/query-error";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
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
    <div className="max-w-52 space-y-0.5">
      <p className="truncate" title={source.title}>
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
  if (query.isPending) return <p role="status">Đang tải danh sách mục…</p>;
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
    <div className="space-y-4">
      {profile === ALL_PROFILES && (
        <p className="text-sm text-muted-foreground">
          {research
            ? "Danh sách gồm đơn vị cảnh báo của mọi cấu hình, kể cả cấu hình nghiên cứu, thử nghiệm và lượt quét không ghi cấu hình"
            : `Danh sách gồm đơn vị cảnh báo của các cấu hình chuẩn (${Object.keys(STANDARD_PROFILES).join(", ")})`}
          : một vị trí mã được nhiều cấu hình quét xuất hiện một lần cho mỗi cấu
          hình, nên tổng số mục không phải số vị trí lỗi duy nhất.
        </p>
      )}
      {pastEnd ? (
        <div className="flex flex-wrap items-center gap-3 rounded-md border border-dashed p-6 text-muted-foreground">
          <p>
            Trang này không có mục; danh sách khớp bộ lọc có {data.total} mục.
          </p>
          <Button variant="outline" size="sm" onClick={() => onPageChange(1)}>
            Về trang đầu
          </Button>
        </div>
      ) : data.items.length === 0 ? (
        <Empty className="flex-none border border-dashed py-10">
          <EmptyHeader>
            <EmptyMedia variant="icon">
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
        <Table aria-label="Mục cảnh báo">
          <TableHeader>
            <TableRow>
              {[
                ...(showProject ? ["Dự án"] : []),
                "Nguồn",
                "Vị trí",
                "Nhóm/CWE",
                "Mức",
                "Danh sách",
                "Công cụ",
                VERDICT_COLUMN,
              ].map((heading) => (
                <TableHead key={heading}>{heading}</TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {data.items.map((unit) => (
              <TableRow key={`${unit.scan.id}/${unit.id}`}>
                {showProject && (
                  <TableCell className="max-w-36 truncate">
                    <Link
                      to={paths.project.path}
                      params={{ projectId: unit.scan.project_id }}
                      search={{
                        tab: "findings",
                        profile,
                        research: research || undefined,
                      }}
                      className="underline-offset-4 hover:underline"
                    >
                      {unit.scan.project_name}
                    </Link>
                  </TableCell>
                )}
                <TableCell>
                  <SourceCell unit={unit} />
                </TableCell>
                <TableCell>
                  <Link
                    to={paths.scan.path}
                    params={{ scanId: unit.scan.id }}
                    search={{ unit: unit.id }}
                    aria-label={`Mở mục ${location(unit)}`}
                    className="block max-w-56 font-mono text-xs break-all text-primary underline-offset-4 hover:underline"
                  >
                    {location(unit)}
                  </Link>
                </TableCell>
                <TableCell>
                  <span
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
                  <Badge variant="outline">{unit.priority}</Badge>
                </TableCell>
                <TableCell className="whitespace-normal">
                  {bucketLabel(bucketOf(unit))}
                </TableCell>
                <TableCell className="max-w-32 text-xs whitespace-normal">
                  {toolNames(unit.tools) || "—"}
                </TableCell>
                <TableCell className="whitespace-nowrap">
                  <VerdictCell unit={unit} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {/* Past the end it would read "41–40 / 40"; the notice above offers the way back. */}
      {!pastEnd && (
        <PaginationBar
          page={page}
          pageSize={data.limit}
          total={data.total}
          disabled={query.isFetching}
          onPageChange={onPageChange}
        />
      )}
    </div>
  );
}
