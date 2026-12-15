import { useState, type ReactNode } from "react";
import { CreateScanDialog } from "@/features/scans/components/create-scan-dialog";
import { ScansList } from "@/features/scans/components/scans-list";
import type { ScanSelection } from "@/features/scans/components/scans-table";
import type { ScanListItem } from "@/features/scans/types";

/** The "Lượt quét" tab of a project: the create button and that project's scans, paged locally. */
export function ProjectScans({
  projectId,
  profilesWithoutJoern,
  includeArchived,
  toolbar,
  closedReason,
  selection,
  renderBadges,
}: {
  projectId: string;
  profilesWithoutJoern: string[];
  /** Also list archived scans. */
  includeArchived?: boolean;
  /** Controls the page adds above the list (archived toggle, selection actions). */
  toolbar?: ReactNode;
  /** Set when the project is archived or in the trash: no new scan. */
  closedReason?: string;
  selection?: ScanSelection;
  renderBadges?: (scan: ScanListItem) => ReactNode;
}) {
  const [page, setPage] = useState(1);
  const createButton = closedReason ? (
    <p className="max-w-sm text-sm text-muted-foreground">{closedReason}</p>
  ) : (
    <CreateScanDialog
      projectId={projectId}
      profilesWithoutJoern={profilesWithoutJoern}
    />
  );
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-muted-foreground">
          Mọi lượt quét của dự án này, mới nhất trước.
        </p>
        {createButton}
      </div>
      {toolbar}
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
