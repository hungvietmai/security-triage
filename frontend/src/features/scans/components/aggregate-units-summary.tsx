import { UserCheckIcon } from "lucide-react";
import type { ReactNode } from "react";
import { QueryError } from "@/components/common/query-error";
import { Skeleton } from "@/components/ui/skeleton";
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
import { cn } from "@/lib/utils";

const LIST_HEADING = "Đơn vị cảnh báo theo danh sách";

/**
 * One count as a tile. The term and its colon stay one text run with the number as the next
 * sibling (`dt` then `dd`), which the tests and the full-stack specs read. A reviewer's verdict has
 * a dashed outline, as its badge does, so it never reads as an analysis result.
 */
function Count({
  label,
  value,
  emphasis = false,
  verdict = false,
}: {
  label: string;
  value: number | undefined;
  emphasis?: boolean;
  verdict?: boolean;
}) {
  return (
    <div
      className={cn(
        // One line per count (label, then the number at the end), so the list below starts higher.
        "flex min-w-0 items-baseline justify-between gap-3 rounded-lg px-3 py-2",
        verdict
          ? "outline-1 -outline-offset-1 outline-muted-foreground/35 outline-dashed"
          : emphasis
            ? "bg-primary/6 ring-1 ring-primary/30 ring-inset"
            : "bg-muted/45 ring-1 ring-border/70 ring-inset",
      )}
    >
      <dt className="text-xs leading-snug text-muted-foreground">{label}:</dt>
      <dd
        className={cn(
          "shrink-0 text-lg leading-none font-semibold tracking-tight tabular-nums",
          value === undefined && "text-muted-foreground",
        )}
      >
        {value === undefined ? "—" : value.toLocaleString("vi-VN")}
      </dd>
    </div>
  );
}

/** The frame of the totals: a titled card, its counts and the reviewer's disclaimer at its foot. */
function SummaryFrame({
  description,
  children,
}: {
  description: ReactNode;
  children: ReactNode;
}) {
  return (
    <section
      aria-label="Số liệu tổng"
      className="overflow-hidden rounded-xl bg-card text-sm text-card-foreground shadow-xs ring-1 ring-border contain-inline-size"
    >
      <div className="space-y-1 border-b px-4 py-3.5 sm:px-5">
        <h2 className="text-base leading-snug font-semibold">Số liệu tổng</h2>
        <p className="leading-relaxed text-muted-foreground">{description}</p>
      </div>
      {children}
      <p className="flex gap-2 border-t bg-muted/30 px-4 py-2.5 text-xs leading-relaxed text-muted-foreground sm:px-5">
        <UserCheckIcon aria-hidden className="mt-0.5 size-3.5 shrink-0" />
        {VERDICT_DISCLAIMER}
      </p>
    </section>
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
      <div className="space-y-3 rounded-xl bg-card p-4 shadow-xs ring-1 ring-border sm:p-5">
        <p role="status" className="text-sm text-muted-foreground">
          Đang tải số liệu tổng…
        </p>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {Array.from({ length: 4 }, (_, index) => (
            <Skeleton key={index} className="h-10 rounded-lg" />
          ))}
        </div>
      </div>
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
      <SummaryFrame
        description={
          <>
            Số liệu theo từng cấu hình
            {research ? ", kể cả cấu hình nghiên cứu, thử nghiệm" : " chuẩn"}
            {where}. {OVERVIEW_SCOPE_NOTE[scope]} {NOT_COUNTED_NOTE}
          </>
        }
      >
        <div className="p-4 sm:p-5">
          <ProfileBreakdown
            profiles={overview.by_profile}
            projectId={projectId}
            research={research}
            scope={scope}
          />
        </div>
      </SummaryFrame>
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
    <SummaryFrame
      description={
        counted
          ? `Tính trên ${overview.result_scans.toLocaleString("vi-VN")} lượt quét có kết quả được tính của ${profileName(profile)}, thuộc ${overview.snapshots_with_result.toLocaleString("vi-VN")} bản mã nguồn${where}. Các số này chỉ theo cấu hình, phạm vi${projectId ? " và dự án" : ""}, không theo các bộ lọc khác.`
          : `${profileName(profile)} chưa có lượt quét nào có kết quả trong phạm vi này${projectId ? " của dự án" : ""}.${others.length > 0 ? ` Cấu hình có kết quả: ${others.map((entry) => profileGroupName(entry.profile)).join("; ")}.` : ""}${hiddenNote ? ` Có kết quả ở ${hiddenNote}` : ""}`
      }
    >
      <div className="grid divide-y xl:grid-cols-2 xl:divide-x xl:divide-y-0">
        <div className="flex flex-col gap-3 p-4 sm:p-5">
          <h3 className="text-xs font-medium text-muted-foreground">
            {LIST_HEADING}
          </h3>
          <dl
            className="grid flex-1 auto-rows-fr grid-cols-2 gap-3 sm:grid-cols-4"
            aria-label={LIST_HEADING}
          >
            {(Object.keys(UNIT_BUCKETS) as UnitBucket[]).map((bucket) => (
              <Count
                key={bucket}
                label={UNIT_BUCKETS[bucket]}
                value={counted ? overview.units[bucket] : undefined}
                emphasis={bucket === "review"}
              />
            ))}
          </dl>
        </div>
        <div className="flex flex-col gap-3 p-4 sm:p-5">
          <h3 className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
            <UserCheckIcon aria-hidden className="size-3.5" />
            {VERDICT_COLUMN}
          </h3>
          <dl
            className="grid flex-1 auto-rows-fr grid-cols-2 gap-3 sm:grid-cols-4"
            aria-label={VERDICT_COLUMN}
          >
            <Count
              label={`${VERDICT_COLUMN}, đã ghi`}
              value={counted ? overview.verdicts.reviewed : undefined}
              verdict
            />
            {(Object.keys(VERDICTS) as Verdict[]).map((verdict) => (
              <Count
                key={verdict}
                label={VERDICTS[verdict]}
                value={counted ? overview.verdicts[verdict] : undefined}
                verdict
              />
            ))}
          </dl>
        </div>
      </div>
    </SummaryFrame>
  );
}
