import { QueryError } from "@/components/common/query-error";
import { useOverview } from "@/features/scans/api/get-overview";
import {
  VERDICT_COLUMN,
  VERDICT_DISCLAIMER,
  VERDICTS,
  type OverviewScope,
  type UnitBucket,
  type Verdict,
} from "@/features/scans/types";
import { UNIT_BUCKETS } from "@/features/scans/utils/reviews";

function Count({ label, value }: { label: string; value: number | undefined }) {
  return (
    <div className="flex gap-1">
      <dt className="text-muted-foreground">{label}:</dt>
      <dd className="font-medium tabular-nums">
        {value === undefined ? "—" : value.toLocaleString("vi-VN")}
      </dd>
    </div>
  );
}

/**
 * Totals of the counted results (scope and project only) beside a cross-scan unit list: the
 * analysis lists and, in a block of their own, the reviewer's verdicts.
 */
export function AggregateUnitsSummary({
  scope,
  projectId,
}: {
  scope: OverviewScope;
  projectId?: string;
}) {
  const query = useOverview({ scope, projectId });
  if (query.isPending)
    return (
      <p role="status" className="text-sm text-muted-foreground">
        Đang tải số liệu tổng…
      </p>
    );
  if (query.isError)
    return (
      <QueryError
        error={query.error}
        title="Không tải được số liệu tổng"
        onRetry={() => void query.refetch()}
        retrying={query.isFetching}
      />
    );
  const overview = query.data;
  // Without a counted result there is nothing to count: "—", never a 0 that reads as "no findings".
  const counted = overview.result_scans > 0;
  return (
    <section
      aria-label="Số liệu tổng"
      className="space-y-2 rounded-md border p-3 text-sm"
    >
      <p className="text-muted-foreground">
        {counted
          ? `Tính trên ${overview.result_scans.toLocaleString("vi-VN")} lượt quét có kết quả. Các số này chỉ theo phạm vi${projectId ? " và dự án" : ""}, không theo các bộ lọc khác.`
          : `Chưa có lượt quét nào có kết quả trong phạm vi này${projectId ? " của dự án" : ""}.`}
      </p>
      <dl
        className="flex flex-wrap gap-x-6 gap-y-1"
        aria-label="Kết quả phân tích"
      >
        {(Object.keys(UNIT_BUCKETS) as UnitBucket[]).map((bucket) => (
          <Count
            key={bucket}
            label={UNIT_BUCKETS[bucket]}
            value={counted ? overview.units[bucket] : undefined}
          />
        ))}
      </dl>
      <dl
        className="flex flex-wrap gap-x-6 gap-y-1"
        aria-label={VERDICT_COLUMN}
      >
        <Count
          label={`${VERDICT_COLUMN}, đã ghi`}
          value={counted ? overview.verdicts.reviewed : undefined}
        />
        {(Object.keys(VERDICTS) as Verdict[]).map((verdict) => (
          <Count
            key={verdict}
            label={VERDICTS[verdict]}
            value={counted ? overview.verdicts[verdict] : undefined}
          />
        ))}
      </dl>
      <p className="text-xs text-muted-foreground">{VERDICT_DISCLAIMER}</p>
    </section>
  );
}
