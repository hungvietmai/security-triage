import { useState } from "react";
import { AggregateUnitsFilterBar } from "@/features/scans/components/aggregate-units-filters";
import { AggregateUnitsSummary } from "@/features/scans/components/aggregate-units-summary";
import { AggregateUnitsTable } from "@/features/scans/components/aggregate-units-table";
import type { AggregateUnitsFilters } from "@/features/scans/types";

/** The project's units across its scans, with the project's totals; filters live in the tab. */
export function ProjectUnits({ projectId }: { projectId: string }) {
  const [filters, setFilters] = useState<AggregateUnitsFilters>({
    scope: "latest",
  });
  const [page, setPage] = useState(1);
  return (
    <div className="space-y-4">
      <AggregateUnitsSummary scope={filters.scope} projectId={projectId} />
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
        page={page}
        onPageChange={setPage}
        showProject={false}
      />
    </div>
  );
}
