import { useState } from "react";
import { AggregateUnitsFilterBar } from "@/features/scans/components/aggregate-units-filters";
import { AggregateUnitsSummary } from "@/features/scans/components/aggregate-units-summary";
import { AggregateUnitsTable } from "@/features/scans/components/aggregate-units-table";
import { ProfileFilter } from "@/features/scans/components/profile-filter";
import type { AggregateUnitsFilters } from "@/features/scans/types";
import { ALL_PROFILES } from "@/features/scans/utils/profiles";

/**
 * The project's units across its scans, with the project's totals. The configuration comes from
 * the page URL (as on the overview and the alerts page); the other filters live in the tab.
 */
export function ProjectUnits({
  projectId,
  profile,
  research,
  onProfileChange,
}: {
  projectId: string;
  /** A profile, or ALL_PROFILES. */
  profile: string;
  research: boolean;
  onProfileChange: (next: { profile?: string; research?: boolean }) => void;
}) {
  const [filters, setFilters] = useState<AggregateUnitsFilters>({
    scope: "latest",
  });
  const [page, setPage] = useState(1);
  return (
    <div className="space-y-4">
      <ProfileFilter
        value={profile}
        showResearch={research}
        projectId={projectId}
        onChange={(next) => {
          onProfileChange(next);
          setPage(1);
        }}
        description={
          profile === ALL_PROFILES
            ? "Mỗi cấu hình được tính riêng; một vị trí có thể xuất hiện một lần cho mỗi cấu hình."
            : "Chỉ đơn vị cảnh báo của các lượt quét theo cấu hình này."
        }
      />
      <AggregateUnitsSummary
        scope={filters.scope}
        projectId={projectId}
        profile={profile}
        research={research}
      />
      <AggregateUnitsFilterBar
        value={filters}
        onChange={(next) => {
          setFilters((current) => ({ ...current, ...next }));
          setPage(1);
        }}
      />
      <AggregateUnitsTable
        filters={filters}
        projectId={projectId}
        profile={profile}
        research={research}
        page={page}
        onPageChange={setPage}
        showProject={false}
      />
    </div>
  );
}
