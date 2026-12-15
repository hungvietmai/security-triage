import { useState } from "react";
import { AggregateUnitsFilterBar } from "@/features/scans/components/aggregate-units-filters";
import { AggregateUnitsSummary } from "@/features/scans/components/aggregate-units-summary";
import { AggregateUnitsTable } from "@/features/scans/components/aggregate-units-table";
import { ProfileFilter } from "@/features/scans/components/profile-filter";
import type { AggregateUnitsFilters } from "@/features/scans/types";
import { profileFilterNote } from "@/features/scans/utils/profiles";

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
  const [local, setFilters] = useState<AggregateUnitsFilters>({
    scope: "latest",
  });
  // The cumulative scope exists only in the research view (as on the alerts page): leaving it,
  // however the URL changed, counts the newest result of each snapshot again.
  const filters: AggregateUnitsFilters = research
    ? local
    : { ...local, scope: "latest" };
  const [page, setPage] = useState(1);
  return (
    <div className="space-y-4">
      <ProfileFilter
        value={profile}
        showResearch={research}
        projectId={projectId}
        onChange={(next) => {
          onProfileChange(next);
          if (next.research === false)
            setFilters((current) => ({ ...current, scope: "latest" }));
          setPage(1);
        }}
        description={profileFilterNote(profile, research)}
      />
      <AggregateUnitsSummary
        scope={filters.scope}
        projectId={projectId}
        profile={profile}
        research={research}
      />
      <AggregateUnitsFilterBar
        value={filters}
        showScope={research}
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
