import { Link } from "@tanstack/react-router";
import { InfoIcon } from "lucide-react";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { paths } from "@/config/paths";
import {
  ALL_PROFILES_NOTE,
  VERDICT_COLUMN,
  type OverviewScope,
  type ProfileTotals,
  type UnitBucket,
} from "@/features/scans/types";
import {
  EVERY_PROFILE_LABEL,
  hiddenProfilesNote,
  isStandardProfile,
  profileGroupName,
  STANDARD_PROFILES,
  UNRECORDED_PROFILE_LABEL,
  visibleProfiles,
} from "@/features/scans/utils/profiles";
import { UNIT_BUCKETS } from "@/features/scans/utils/reviews";

const num = (value: number) => value.toLocaleString("vi-VN");

/** Standard configurations first (default first), then the others by name, none last. */
function ordered(profiles: ProfileTotals[]) {
  const standard = Object.keys(STANDARD_PROFILES);
  const rank = (profile: string | null) =>
    profile === null
      ? standard.length + 1
      : isStandardProfile(profile)
        ? standard.indexOf(profile)
        : standard.length;
  return [...profiles].sort(
    (a, b) =>
      rank(a.profile) - rank(b.profile) ||
      (a.profile ?? "").localeCompare(b.profile ?? ""),
  );
}

/**
 * The counted results of each configuration on a row of its own, never added up: the same code
 * scanned under two configurations is a unit of each. A unit count opens the alerts page with the
 * same configuration, list, project, scope and view, so the page's total is the number. Normal use lists the standard configurations and only
 * counts the others; scans that recorded no configuration are a row of their own in the research
 * view only, never counted as a research configuration.
 */
export function ProfileBreakdown({
  profiles,
  projectId,
  research = false,
  scope = "latest",
}: {
  profiles: ProfileTotals[];
  projectId?: string;
  /** Shows research configurations as rows (else only counted) and keeps them selectable in links. */
  research?: boolean;
  /** The scope the rows were counted in; links carry it (`all` exists in the research view only). */
  scope?: OverviewScope;
}) {
  const { shown, ...left } = visibleProfiles(profiles, research);
  const rows = ordered(shown);
  const note = hiddenProfilesNote(left);
  return (
    <div className="space-y-3">
      <div className="space-y-1 text-sm leading-relaxed text-muted-foreground">
        <p className="flex gap-2">
          <InfoIcon aria-hidden className="mt-0.5 size-4 shrink-0" />
          {ALL_PROFILES_NOTE}
        </p>
        {note && <p className="pl-6">{note}</p>}
      </div>
      {rows.length === 0 ? (
        <p className="rounded-lg border border-dashed p-4 text-sm text-muted-foreground">
          {profiles.length === 0
            ? "Chưa có lượt quét nào ở cấu hình nào."
            : "Chưa có lượt quét nào ở cấu hình dùng thông thường."}
        </p>
      ) : (
        // A frame of its own inside the card that holds it; the table scrolls inside on narrow
        // screens instead of widening the page.
        <div className="overflow-hidden rounded-lg ring-1 ring-border contain-inline-size [&_td]:py-2.5 [&_th]:h-auto [&_th]:py-2 [&_th]:align-bottom [&_th]:text-xs [&_th]:leading-snug [&_th]:font-medium [&_th]:whitespace-normal [&_th]:text-muted-foreground [&_thead_tr]:bg-muted/60">
          <Table
            aria-label="Số liệu theo cấu hình"
            className="[&_td:first-child]:pl-3 [&_td:last-child]:pr-3 [&_th:first-child]:pl-3 [&_th:last-child]:pr-3"
          >
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead className="min-w-48">Cấu hình</TableHead>
                <TableHead className="text-right">Lượt quét</TableHead>
                <TableHead className="min-w-24 text-right">
                  Lượt quét có kết quả được tính
                </TableHead>
                <TableHead className="min-w-24 text-right">
                  Bản mã nguồn có kết quả
                </TableHead>
                {(Object.keys(UNIT_BUCKETS) as UnitBucket[]).map((bucket) => (
                  <TableHead key={bucket} className="min-w-20 text-right">
                    Đơn vị: {UNIT_BUCKETS[bucket]}
                  </TableHead>
                ))}
                <TableHead className="min-w-28 text-right">
                  {VERDICT_COLUMN} (mục rà chính)
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((row) => {
                const name = profileGroupName(row.profile);
                const counted = row.result_scans > 0;
                return (
                  <TableRow key={row.profile ?? "(none)"}>
                    <TableCell className="max-w-72 font-medium whitespace-normal">
                      {name}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {num(row.scans.total)}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {num(row.result_scans)}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {num(row.snapshots_with_result)}
                    </TableCell>
                    {(Object.keys(UNIT_BUCKETS) as UnitBucket[]).map(
                      (bucket) => (
                        <TableCell
                          key={bucket}
                          className="text-right tabular-nums"
                        >
                          {!counted ? (
                            <span className="text-muted-foreground">—</span>
                          ) : row.profile === null ? (
                            // No filter names them: their units are in the list of every configuration.
                            num(row.units[bucket])
                          ) : (
                            <Link
                              to={paths.findings.path}
                              search={{
                                profile: row.profile,
                                list: bucket,
                                project: projectId,
                                research: research || undefined,
                                scope: scope === "all" ? scope : undefined,
                              }}
                              aria-label={`${num(row.units[bucket])} đơn vị ${UNIT_BUCKETS[bucket]} của ${name}: mở trang Cảnh báo`}
                              className="font-medium text-primary underline-offset-4 hover:underline"
                            >
                              {num(row.units[bucket])}
                            </Link>
                          )}
                        </TableCell>
                      ),
                    )}
                    <TableCell className="text-right tabular-nums">
                      {counted ? (
                        `${num(row.verdicts.reviewed_on_review_list)} / ${num(row.units.review)}`
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
      {rows.some(({ profile }) => profile === null) && (
        <p className="text-xs text-muted-foreground">
          {`${UNRECORDED_PROFILE_LABEL}: lượt quét không lưu tên cấu hình. Đơn vị của chúng chỉ nằm trong danh sách của “${EVERY_PROFILE_LABEL}”, không lọc riêng được.`}
        </p>
      )}
    </div>
  );
}
