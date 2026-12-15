import { FileArchiveIcon } from "lucide-react";
import { useRef, useState, type ReactNode } from "react";
import { PaginationBar } from "@/components/common/pagination-bar";
import { QueryError } from "@/components/common/query-error";
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import {
  SNAPSHOTS_PAGE_SIZE,
  useSnapshots,
} from "@/features/scans/api/get-snapshots";
import { CreateScanDialog } from "@/features/scans/components/create-scan-dialog";
import { SnapshotsTable } from "@/features/scans/components/snapshots-table";
import { UploadSourceDialog } from "@/features/scans/components/upload-source-dialog";
import type { Snapshot } from "@/features/scans/types";

/** The project's "Mã nguồn" tab: upload, the snapshots the project holds, and scanning one. */
export function ProjectSources({
  projectId,
  profilesWithoutJoern,
  includeArchived,
  toolbar,
  closedReason,
  renderBadges,
  renderActions,
}: {
  projectId: string;
  profilesWithoutJoern: readonly string[];
  /** Also list archived snapshots. */
  includeArchived?: boolean;
  /** Controls the page adds beside the upload button (e.g. "Hiện bản đã lưu trữ"). */
  toolbar?: ReactNode;
  /** Set when the project is archived or in the trash: no upload, no new scan. */
  closedReason?: string;
  renderBadges?: (snapshot: Snapshot) => ReactNode;
  renderActions?: (snapshot: Snapshot) => ReactNode;
}) {
  const [page, setPage] = useState(1);
  const [target, setTarget] = useState<Snapshot | null>(null);
  const [scanOpen, setScanOpen] = useState(false);
  // The button that opened the scan dialog; focus goes back to it when the dialog closes.
  const opener = useRef<HTMLElement | null>(null);
  const snapshots = useSnapshots({ projectId, page, includeArchived });

  function scan(snapshot: Snapshot, from: HTMLElement | null) {
    opener.current = from;
    setTarget(snapshot);
    setScanOpen(true);
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-muted-foreground">
          Mỗi bản mã nguồn là một snapshot bất biến có SHA-256; quét lại sẽ dùng
          đúng các byte đó.
        </p>
        <div className="flex flex-wrap items-center gap-4">
          {toolbar}
          {closedReason ? (
            <p className="max-w-sm text-sm text-muted-foreground">
              {closedReason}
            </p>
          ) : (
            <UploadSourceDialog projectId={projectId} onScan={scan} />
          )}
        </div>
      </div>
      {snapshots.isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : snapshots.isError ? (
        <QueryError
          error={snapshots.error}
          onRetry={() => void snapshots.refetch()}
          retrying={snapshots.isFetching}
        />
      ) : snapshots.data.items.length === 0 ? (
        <Empty className="flex-none border border-dashed py-12">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <FileArchiveIcon />
            </EmptyMedia>
            <EmptyTitle>Chưa có bản mã nguồn</EmptyTitle>
            <EmptyDescription>
              Tải lên một tệp ZIP hoặc thư mục, hoặc tạo scan từ gói npm hoặc
              commit GitHub; bản mã nguồn sẽ xuất hiện ở đây.
            </EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : (
        <>
          <SnapshotsTable
            snapshots={snapshots.data.items}
            onScan={scan}
            renderBadges={renderBadges}
            renderActions={renderActions}
          />
          <PaginationBar
            page={page}
            pageSize={SNAPSHOTS_PAGE_SIZE}
            total={snapshots.data.total}
            disabled={snapshots.isFetching}
            onPageChange={setPage}
          />
        </>
      )}
      <CreateScanDialog
        key={target?.id ?? "none"}
        projectId={projectId}
        profilesWithoutJoern={profilesWithoutJoern}
        snapshot={target ?? undefined}
        trigger={null}
        returnFocusTo={() => opener.current}
        open={scanOpen && target !== null}
        onOpenChange={setScanOpen}
      />
    </div>
  );
}
