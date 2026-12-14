import { useState } from "react";
import { CreateScanDialog } from "@/features/scans/components/create-scan-dialog";
import { ScansList } from "@/features/scans/components/scans-list";

/** The "Lượt quét" tab of a project: the create button and that project's scans, paged locally. */
export function ProjectScans({
  projectId,
  profilesWithoutJoern,
}: {
  projectId: string;
  profilesWithoutJoern: string[];
}) {
  const [page, setPage] = useState(1);
  const createButton = (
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
      <ScansList
        params={{ page, projectId }}
        showProject={false}
        onPageChange={setPage}
      />
    </div>
  );
}
