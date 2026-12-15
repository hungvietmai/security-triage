import { useState, type ReactNode } from "react";
import { ScansList } from "@/features/scans/components/scans-list";
import type { ScanSelection } from "@/features/scans/components/scans-table";
import type { ScanListItem } from "@/features/scans/types";

/**
 * The "Lượt quét" tab of a project: that project's scans, paged locally. Creating a scan is the
 * page's own action (its header), so the tab holds only the list and its controls.
 */
export function ProjectScans({
  projectId,
  includeArchived,
  toolbar,
  bulkActions,
  closedReason,
  selection,
  renderBadges,
}: {
  projectId: string;
  /** Also list archived scans. */
  includeArchived?: boolean;
  /** Controls the page adds beside the heading (e.g. the archived toggle). */
  toolbar?: ReactNode;
  /** Actions over the selected scans, shown above the list (a slot the page fills). */
  bulkActions?: ReactNode;
  /** Set when the project is archived or in the trash: no new scan. */
  closedReason?: string;
  selection?: ScanSelection;
  renderBadges?: (scan: ScanListItem) => ReactNode;
}) {
  const [page, setPage] = useState(1);
  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div className="min-w-0 space-y-1">
          <h2 className="text-base leading-snug font-semibold">
            Lượt quét của dự án
          </h2>
          <p className="text-sm text-muted-foreground">
            Mọi lượt quét của dự án này, mới nhất trước.
          </p>
        </div>
        {toolbar && (
          <div className="flex shrink-0 flex-wrap items-center gap-3">
            {toolbar}
          </div>
        )}
      </div>
      {closedReason && (
        <p className="rounded-lg border border-dashed px-4 py-3 text-sm text-muted-foreground">
          {closedReason}
        </p>
      )}
      {bulkActions}
      <ScansList
        params={{
          page,
          projectId,
          ...(includeArchived && { includeArchived }),
        }}
        showProject={false}
        onPageChange={setPage}
        selection={selection}
        renderBadges={renderBadges}
      />
    </div>
  );
}
