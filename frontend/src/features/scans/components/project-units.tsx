import { useState } from "react";
import { useOverview } from "@/features/scans/api/get-overview";
import { AggregateUnitsFilterBar } from "@/features/scans/components/aggregate-units-filters";
import { AggregateUnitsSummary } from "@/features/scans/components/aggregate-units-summary";
import { AggregateUnitsTable } from "@/features/scans/components/aggregate-units-table";
import { ProfileFilter } from "@/features/scans/components/profile-filter";
import type { AggregateUnitsFilters } from "@/features/scans/types";
import { UnknownProfileNotice } from "@/features/scans/components/unknown-profile-notice";
import {
  isUnknownProfileError,
  profileFilterNote,
  statisticsFilter,
} from "@/features/scans/utils/profiles";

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
  // Any change of what is listed starts again from the first page, including a configuration
  // changed by Back or Forward (it lives in the page URL, the other filters here).
  const view = JSON.stringify([profile, research, filters]);
  const [seen, setSeen] = useState(view);
  const [page, setPage] = useState(1);
  if (seen !== view) {
    setSeen(view);
    setPage(1);
  }
  // The summary's own request (same key): an unknown configuration is said once, with the way back.
  const overview = useOverview({
    ...statisticsFilter({ profile, research, scope: filters.scope }),
    projectId,
  });
  const unknown = isUnknownProfileError(overview.error);
  return (
    <div className="space-y-4">
      <div className="min-w-0 space-y-1">
        <h2 className="text-base leading-snug font-semibold">
          Cảnh báo của dự án
        </h2>
        <p className="max-w-3xl text-sm text-muted-foreground">
          Đơn vị cảnh báo trong các lượt quét của dự án này, đếm theo một cấu
          hình phân tích; mở một dòng để xem bằng chứng.
        </p>
      </div>
      <ProfileFilter
        value={profile}
        showResearch={research}
        projectId={projectId}
        onChange={(next) => {
          onProfileChange(next);
          if (next.research === false)
            setFilters((current) => ({ ...current, scope: "latest" }));
        }}
        description={profileFilterNote(profile, research)}
        unknown={unknown}
      />
      {unknown ? (
        <UnknownProfileNotice
          profile={profile}
          onReset={() => onProfileChange({ profile: undefined })}
        />
      ) : (
        <>
          <AggregateUnitsSummary
            scope={filters.scope}
            projectId={projectId}
            profile={profile}
            research={research}
          />
          <AggregateUnitsFilterBar
            value={filters}
            showScope={research}
            onChange={(next) =>
              setFilters((current) => ({ ...current, ...next }))
            }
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
        </>
      )}
    </div>
  );
}
