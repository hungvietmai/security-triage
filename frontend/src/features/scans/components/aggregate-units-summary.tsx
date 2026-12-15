import { QueryError } from "@/components/common/query-error";
import { useOverview } from "@/features/scans/api/get-overview";
import { ProfileBreakdown } from "@/features/scans/components/profile-breakdown";
import {
  NOT_COUNTED_NOTE,
  OVERVIEW_SCOPE_NOTE,
  VERDICT_COLUMN,
  VERDICT_DISCLAIMER,
  VERDICTS,
  type OverviewScope,
  type UnitBucket,
  type Verdict,
} from "@/features/scans/types";
import {
  ALL_PROFILES,
  hiddenProfilesNote,
  isUnknownProfileError,
  profileGroupName,
  profileName,
  statisticsFilter,
  visibleProfiles,
} from "@/features/scans/utils/profiles";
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
 * Totals of the counted results (configuration, scope and project only) beside a cross-scan unit
 * list: the analysis lists and, in a block of their own, the reviewer's verdicts. With all
 * configurations (the standard ones, or every one in the research view), one row per
 * configuration and no grand total of units.
 */
export function AggregateUnitsSummary({
  scope: requested,
  projectId,
  profile,
  research = false,
}: {
  scope: OverviewScope;
  projectId?: string;
  /** A profile, or ALL_PROFILES. */
  profile: string;
  research?: boolean;
}) {
  const { profiles, scope } = statisticsFilter({
    profile,
    research,
    scope: requested,
  });
  const query = useOverview({ scope, projectId, profiles });
  if (query.isPending)
    return (
      <p role="status" className="text-sm text-muted-foreground">
        Đang tải số liệu tổng…
      </p>
    );
  // An unknown configuration is said once by the page (UnknownProfileNotice), with the way back.
  if (isUnknownProfileError(query.error)) return null;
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
  const where = `${scope === "all" ? " (cộng dồn mọi lượt quét có kết quả)" : ""}${projectId ? " của dự án" : ""}`;
  if (profile === ALL_PROFILES)
    return (
      <section
        aria-label="Số liệu tổng"
        className="space-y-2 rounded-md border p-3 text-sm"
      >
        <p className="text-muted-foreground">
          Số liệu theo từng cấu hình
          {research ? ", kể cả cấu hình nghiên cứu, thử nghiệm" : " chuẩn"}
          {where}. {OVERVIEW_SCOPE_NOTE[scope]} {NOT_COUNTED_NOTE}
        </p>
        <ProfileBreakdown
          profiles={overview.by_profile}
          projectId={projectId}
          research={research}
          scope={scope}
        />
        <p className="text-xs text-muted-foreground">{VERDICT_DISCLAIMER}</p>
      </section>
    );
  // Without a counted result there is nothing to count: "—", never a 0 that reads as "no findings".
  const counted = overview.result_scans > 0;
  const { shown: others, ...left } = visibleProfiles(
    overview.by_profile.filter(
      (entry) => entry.result_scans > 0 && entry.profile !== profile,
    ),
    research,
  );
  const hiddenNote = hiddenProfilesNote(left);
  return (
    <section
      aria-label="Số liệu tổng"
      className="space-y-2 rounded-md border p-3 text-sm"
    >
      <p className="text-muted-foreground">
        {counted
          ? `Tính trên ${overview.result_scans.toLocaleString("vi-VN")} lượt quét có kết quả được tính của ${profileName(profile)}, thuộc ${overview.snapshots_with_result.toLocaleString("vi-VN")} bản mã nguồn${where}. Các số này chỉ theo cấu hình, phạm vi${projectId ? " và dự án" : ""}, không theo các bộ lọc khác.`
          : `${profileName(profile)} chưa có lượt quét nào có kết quả trong phạm vi này${projectId ? " của dự án" : ""}.${others.length > 0 ? ` Cấu hình có kết quả: ${others.map((entry) => profileGroupName(entry.profile)).join("; ")}.` : ""}${hiddenNote ? ` Có kết quả ở ${hiddenNote}` : ""}`}
      </p>
      <dl
        className="flex flex-wrap gap-x-6 gap-y-1"
        aria-label="Đơn vị cảnh báo theo danh sách"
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
