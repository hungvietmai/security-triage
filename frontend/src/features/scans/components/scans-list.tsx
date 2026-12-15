import { ScanSearchIcon, SearchXIcon } from "lucide-react";
import type { ReactNode } from "react";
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
import { useScans, type GetScansParams } from "@/features/scans/api/get-scans";
import {
  ScansTable,
  type ScanSelection,
} from "@/features/scans/components/scans-table";
import { SCANS_PAGE_SIZE, type ScanListItem } from "@/features/scans/types";
import { cn } from "@/lib/utils";

/** Paginated scan table with its loading, empty, out-of-range and error states. */
export function ScansList({
  params,
  filtered = false,
  showProject = true,
  onPageChange,
  selection,
  renderBadges,
}: {
  params: GetScansParams;
  /** True when a filter or search is applied, so an empty list is not "no scans yet". */
  filtered?: boolean;
  showProject?: boolean;
  onPageChange: (page: number) => void;
  selection?: ScanSelection;
  renderBadges?: (scan: ScanListItem) => ReactNode;
}) {
  const scans = useScans(params);
  const data = scans.data;

  if (scans.isError) {
    return (
      <QueryError
        error={scans.error}
        onRetry={() => void scans.refetch()}
        retrying={scans.isFetching}
      />
    );
  }

  if (data?.total === 0) {
    return (
      <Empty className="flex-none border border-dashed bg-card/50 py-12">
        <EmptyHeader>
          <EmptyMedia variant="icon" className="size-10 rounded-xl">
            {filtered ? <SearchXIcon /> : <ScanSearchIcon />}
          </EmptyMedia>
          <EmptyTitle>
            {filtered ? "Không có lượt quét khớp bộ lọc" : "Chưa có lượt quét"}
          </EmptyTitle>
          <EmptyDescription>
            {filtered
              ? "Thử bỏ bớt bộ lọc hoặc đổi từ khóa tìm kiếm."
              : "Lượt quét được tạo từ trang của dự án."}
          </EmptyDescription>
        </EmptyHeader>
      </Empty>
    );
  }

  if (data && data.items.length === 0) {
    return (
      <Empty className="flex-none border border-dashed bg-card/50 py-12">
        <EmptyHeader>
          <EmptyTitle>Trang {params.page} không có lượt quét</EmptyTitle>
          <EmptyDescription>
            Danh sách chỉ có {data.total} lượt quét.
          </EmptyDescription>
        </EmptyHeader>
        <EmptyContent>
          <Button variant="outline" onClick={() => onPageChange(1)}>
            Về trang đầu
          </Button>
        </EmptyContent>
      </Empty>
    );
  }

  return (
    <TableFrame
      // The table's own width must not widen the page (the app's <main> has no min-w-0): the
      // frame takes the column's width and the table scrolls inside it.
      className="contain-inline-size"
      footer={
        data && (
          <PaginationBar
            page={params.page}
            pageSize={params.pageSize ?? SCANS_PAGE_SIZE}
            total={data.total}
            disabled={scans.isFetching}
            onPageChange={onPageChange}
          />
        )
      }
    >
      {/* A new filter or page dims the rows it is about to replace; polling does not. */}
      <div
        aria-busy={scans.isFetching}
        className={cn(
          "transition-opacity",
          scans.isPlaceholderData && "opacity-60",
        )}
      >
        <ScansTable
          scans={data?.items ?? []}
          loading={scans.isPending}
          showProject={showProject}
          selection={selection}
          renderBadges={renderBadges}
        />
      </div>
    </TableFrame>
  );
}
