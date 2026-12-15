import { getRouteApi, Link } from "@tanstack/react-router";
import {
  ArrowRightIcon,
  CheckCircle2Icon,
  CircleDashedIcon,
  ClipboardCheckIcon,
  FileArchiveIcon,
  FolderKanbanIcon,
  ScanSearchIcon,
  ShieldAlertIcon,
  type LucideIcon,
} from "lucide-react";
import { PageHeader } from "@/components/common/page-header";
import { QueryError } from "@/components/common/query-error";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import type { ReactNode } from "react";
import { paths } from "@/config/paths";
import { ServiceStatusList } from "@/features/health/components/service-status-list";
import { CreateProjectDialog } from "@/features/projects/components/create-project-dialog";
import { RecentProjects } from "@/features/projects/components/recent-projects";
import { useOverview } from "@/features/scans/api/get-overview";
import { ProfileBreakdown } from "@/features/scans/components/profile-breakdown";
import { ProfileFilter } from "@/features/scans/components/profile-filter";
import { RecentScans } from "@/features/scans/components/recent-scans";
import { UnknownProfileNotice } from "@/features/scans/components/unknown-profile-notice";
import {
  NOT_COUNTED_NOTE,
  OVERVIEW_SCOPE_NOTE,
  type ProfileTotals,
  type UnitBucket,
} from "@/features/scans/types";
import {
  ALL_PROFILES,
  allProfilesLabel,
  hiddenProfilesNote,
  isUnknownProfileError,
  profileChoice,
  profileGroupName,
  profileName,
  STANDARD_PROFILES,
  statisticsFilter,
  visibleProfiles,
} from "@/features/scans/utils/profiles";
import { UNIT_BUCKETS } from "@/features/scans/utils/reviews";

// Mirrors docs/architecture.md; update as milestones land.
const PIPELINE: { title: string; detail: string; done: boolean }[] = [
  { title: "Quản lý dự án", detail: "Tạo, liệt kê và xem dự án", done: true },
  {
    title: "Nạp mã nguồn",
    detail:
      "Package npm, commit GitHub cố định hoặc ZIP/thư mục tải lên; lưu snapshot có SHA-256",
    done: true,
  },
  {
    title: "Quét Semgrep, CodeQL, Bandit và ESLint",
    detail:
      "Phiên bản đã ghim; Joern chỉ có khi worker được dựng kèm (chế độ Rà sâu, quy tắc G9). Lưu SARIF thô, log, thời gian và lỗi",
    done: true,
  },
  {
    title: "Năm nhóm CWE trong một lượt quét",
    detail:
      "CWE-78, CWE-22, CWE-89, CWE-79, CWE-918: gộp cảnh báo theo vị trí, xếp P1–P4/U theo chính sách của từng nhóm",
    done: true,
  },
  {
    title: "Lọc theo bằng chứng",
    detail:
      "Chỉ CWE-78 và CWE-22 có quy tắc lọc; CWE-89, CWE-79, CWE-918 chỉ phát hiện và giữ. Mục đã lọc vẫn xem lại được cùng lý do",
    done: true,
  },
  {
    title: "Danh sách lượt quét và số liệu tổng quan",
    detail:
      "Danh sách lượt quét theo dự án và toàn hệ thống, số liệu tổng quan; người rà ghi kết luận riêng, không lẫn với kết quả phân tích",
    done: true,
  },
];

const route = getRouteApi("/");

// Vietnamese digit grouping (1.234), as in the rest of the interface.
const num = (value: number) => value.toLocaleString("vi-VN");
const NO_RESULT_HINT = "Cấu hình này chưa có lượt quét nào có kết quả";

/** The selected configuration has no counted result: say so, and name those that have one. */
function NoResultNotice({
  profile,
  others: withResults,
  research,
  onShowAll,
}: {
  profile: string;
  others: ProfileTotals[];
  research: boolean;
  onShowAll: () => void;
}) {
  const { shown: others, ...left } = visibleProfiles(withResults, research);
  const hiddenNote = hiddenProfilesNote(left);
  return (
    <div
      role="status"
      className="flex flex-wrap items-center gap-3 rounded-md border border-dashed p-4 text-sm"
    >
      <p className="min-w-0 flex-1">
        {profileName(profile)} chưa có lượt quét nào có kết quả, nên không có số
        đơn vị cảnh báo để hiển thị (không có nghĩa là không có lỗi).{" "}
        {others.length > 0
          ? `Cấu hình có kết quả: ${others
              .map(
                (entry) =>
                  `${profileGroupName(entry.profile)} (${num(entry.result_scans)} lượt quét)`,
              )
              .join("; ")}.`
          : !hiddenNote
            ? "Chưa cấu hình nào có kết quả."
            : ""}
        {hiddenNote && ` Có kết quả ở ${hiddenNote}`}
      </p>
      {others.length > 0 && (
        <Button variant="outline" size="sm" onClick={onShowAll}>
          Xem {allProfilesLabel(research).toLowerCase()}
        </Button>
      )}
    </div>
  );
}

function StatCard({
  title,
  icon: Icon,
  value,
  hint,
  footer,
  loading = false,
}: {
  title: string;
  icon: LucideIcon;
  value: string | number;
  hint: ReactNode;
  /** A link to the list the number counts, with the same filter. */
  footer?: ReactNode;
  loading?: boolean;
}) {
  return (
    <Card size="sm">
      <CardHeader>
        <CardDescription>{title}</CardDescription>
        <CardAction>
          <Icon className="size-4 text-muted-foreground" />
        </CardAction>
        <CardTitle className="text-2xl tabular-nums">
          {loading ? (
            <Skeleton className="h-8 w-12" />
          ) : typeof value === "number" ? (
            num(value)
          ) : (
            value
          )}
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-2 text-xs text-muted-foreground">
        <div>{hint}</div>
        {footer}
      </CardContent>
    </Card>
  );
}

function PipelineProgress() {
  return (
    <ol className="grid gap-4 md:grid-cols-3 xl:grid-cols-6">
      {PIPELINE.map((step, index) => (
        <li key={step.title} className="flex gap-3 md:flex-col md:gap-2">
          <div className="flex items-center gap-2">
            {step.done ? (
              <CheckCircle2Icon className="size-5 shrink-0 text-emerald-600 dark:text-emerald-400" />
            ) : (
              <CircleDashedIcon className="size-5 shrink-0 text-muted-foreground" />
            )}
            <span className="text-xs text-muted-foreground tabular-nums">
              Bước {index + 1}
            </span>
          </div>
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
              {step.title}
              {!step.done && (
                <Badge variant="outline" className="font-normal">
                  Chưa có
                </Badge>
              )}
            </div>
            <p className="text-xs text-muted-foreground">{step.detail}</p>
          </div>
        </li>
      ))}
    </ol>
  );
}

export function DashboardRoute() {
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const choice = profileChoice(search.profile);
  const all = choice === ALL_PROFILES;
  const research = search.research ?? false;
  // The dashboard counts the newest result of each snapshot only (no scope choice here).
  const overview = useOverview({
    profiles: statisticsFilter({ profile: choice, research }).profiles,
  });
  const data = overview.data;
  const loading = overview.isPending;
  // A configuration the API does not know: said once, with the way back, and no cards of "—".
  const unknown = isUnknownProfileError(overview.error);
  // The cause and the retry are in the alert above the cards; each card only says it has no number.
  const unavailable = overview.isError ? "Không tải được" : null;
  // Without a scan that holds a result there is nothing to count: "—", never a 0 that reads as
  // "no findings".
  const counted = data !== undefined && data.result_scans > 0;
  const value = (read: (overview: NonNullable<typeof data>) => number) =>
    data ? read(data) : "—";
  // Every link from a number carries the configuration it was counted under.
  const findings = (list?: UnitBucket) => ({
    profile: choice,
    list,
    research: research || undefined,
  });

  return (
    <>
      <PageHeader
        title="Tổng quan"
        description="Sàng lọc và xếp ưu tiên cảnh báo lỗ hổng từ Semgrep, CodeQL, Bandit và ESLint cho JavaScript và Python."
        actions={<CreateProjectDialog />}
      />

      <ProfileFilter
        value={choice}
        showResearch={research}
        onChange={(next) =>
          void navigate({
            search: {
              ...search,
              ...next,
              research: (next.research ?? research) || undefined,
            },
          })
        }
        description={
          all
            ? `Mỗi cấu hình được tính riêng trong bảng “Số liệu theo cấu hình”; ${research ? "các ô dưới đây tính mọi cấu hình, kể cả cấu hình nghiên cứu, thử nghiệm và lượt quét không ghi cấu hình." : `các ô dưới đây chỉ tính các cấu hình chuẩn (${Object.keys(STANDARD_PROFILES).join(", ")}).`}`
            : OVERVIEW_SCOPE_NOTE.latest
        }
        unknown={unknown}
      />

      {unknown ? (
        <UnknownProfileNotice
          profile={choice}
          onReset={() =>
            void navigate({ search: { ...search, profile: undefined } })
          }
        />
      ) : (
        overview.isError && (
          <QueryError
            error={overview.error}
            title="Không tải được số liệu tổng quan"
            onRetry={() => void overview.refetch()}
            retrying={overview.isFetching}
          />
        )
      )}

      {!unknown && (
        <div
          className={
            all
              ? "grid gap-4 sm:grid-cols-3"
              : "grid gap-4 sm:grid-cols-2 xl:grid-cols-5"
          }
        >
          <StatCard
            title="Dự án"
            icon={FolderKanbanIcon}
            value={value((o) => o.projects)}
            hint={unavailable ?? "Tổng số dự án, không phụ thuộc cấu hình"}
            loading={loading}
          />
          <StatCard
            title="Bản mã nguồn"
            icon={FileArchiveIcon}
            value={value((o) => o.snapshots)}
            hint={
              unavailable ??
              (data ? (
                <>
                  <span>Đã lưu, mọi cấu hình</span> ·{" "}
                  <span>
                    {num(data.snapshots_with_result)} bản có kết quả được tính
                    {all
                      ? research
                        ? " ở ít nhất một cấu hình"
                        : " ở ít nhất một cấu hình chuẩn"
                      : " ở cấu hình này"}
                  </span>
                </>
              ) : (
                ""
              ))
            }
            loading={loading}
          />
          <StatCard
            title="Lượt quét"
            icon={ScanSearchIcon}
            value={value((o) => o.scans.total)}
            hint={
              unavailable ??
              (data ? (
                <>
                  <span>
                    {num(data.scans.queued + data.scans.running)} đang chạy/chờ
                  </span>{" "}
                  ·{" "}
                  <span>
                    {num(data.result_scans)} lượt quét có kết quả được tính
                  </span>
                  {all &&
                    (research ? " · mọi cấu hình" : " · các cấu hình chuẩn")}
                </>
              ) : (
                ""
              ))
            }
            footer={
              // Each link lists exactly the scans the number counts: the scan list filters one
              // configuration at a time, so "all standard configurations" links each of them.
              all && !research ? (
                <span className="flex flex-wrap gap-x-1">
                  Xem lượt quét:
                  {Object.keys(STANDARD_PROFILES).map((profile, index) => (
                    <span key={profile}>
                      {index > 0 && "· "}
                      <Link
                        to={paths.scans.path}
                        search={{ profile }}
                        className="underline underline-offset-2"
                      >
                        {profile}
                      </Link>
                    </span>
                  ))}
                </span>
              ) : (
                <Link
                  to={paths.scans.path}
                  search={
                    all
                      ? { research: true }
                      : { profile: choice, research: research || undefined }
                  }
                  className="underline underline-offset-2"
                >
                  {all ? "Xem mọi lượt quét" : "Xem lượt quét của cấu hình này"}
                </Link>
              )
            }
            loading={loading}
          />
          {!all && (
            <StatCard
              title="Đơn vị cảnh báo cần rà"
              icon={ShieldAlertIcon}
              value={counted ? data.units.review : "—"}
              hint={
                unavailable ??
                (!data ? (
                  ""
                ) : counted ? (
                  <span className="flex flex-wrap gap-x-1">
                    {(["reference", "filtered", "out_of_scope"] as const).map(
                      (bucket, index) => (
                        <span key={bucket}>
                          {index > 0 && "· "}
                          <Link
                            to={paths.findings.path}
                            search={findings(bucket)}
                            className="underline underline-offset-2"
                          >
                            {UNIT_BUCKETS[bucket]} {num(data.units[bucket])}
                          </Link>
                        </span>
                      ),
                    )}
                  </span>
                ) : (
                  NO_RESULT_HINT
                ))
              }
              footer={
                counted && (
                  <Link
                    to={paths.findings.path}
                    search={findings("review")}
                    className="underline underline-offset-2"
                  >
                    Mở danh sách rà chính ở trang Cảnh báo
                  </Link>
                )
              }
              loading={loading}
            />
          )}
          {!all && (
            <StatCard
              title="Đã có kết luận người rà"
              icon={ClipboardCheckIcon}
              value={
                counted
                  ? `${num(data.verdicts.reviewed_on_review_list)} / ${num(data.units.review)}`
                  : "—"
              }
              hint={
                unavailable ??
                (!data
                  ? ""
                  : counted
                    ? "Đơn vị của danh sách rà chính đã có kết luận của người rà, tách khỏi kết quả phân tích"
                    : NO_RESULT_HINT)
              }
              loading={loading}
            />
          )}
        </div>
      )}

      {data && !all && !counted && (
        <NoResultNotice
          profile={choice}
          others={data.by_profile.filter(
            (entry) => entry.result_scans > 0 && entry.profile !== choice,
          )}
          research={research}
          onShowAll={() =>
            void navigate({ search: { ...search, profile: ALL_PROFILES } })
          }
        />
      )}

      {all && (
        <Card>
          <CardHeader>
            <CardTitle>Số liệu theo cấu hình</CardTitle>
            <CardDescription>
              {OVERVIEW_SCOPE_NOTE.latest} {NOT_COUNTED_NOTE}
            </CardDescription>
          </CardHeader>
          <CardContent>
            {data ? (
              <ProfileBreakdown
                profiles={data.by_profile}
                research={research}
              />
            ) : loading ? (
              <Skeleton className="h-24 w-full" />
            ) : (
              <p className="text-sm text-muted-foreground">—</p>
            )}
          </CardContent>
        </Card>
      )}

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Dự án gần đây</CardTitle>
            <CardDescription>5 dự án được tạo gần nhất</CardDescription>
            <CardAction>
              <Button variant="ghost" size="sm" asChild>
                <Link to={paths.projects.path}>
                  Xem tất cả
                  <ArrowRightIcon data-icon="inline-end" />
                </Link>
              </Button>
            </CardAction>
          </CardHeader>
          <CardContent>
            <RecentProjects />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Dịch vụ</CardTitle>
            <CardDescription>Tự kiểm tra lại mỗi 15 giây</CardDescription>
            <CardAction>
              <Button variant="ghost" size="sm" asChild>
                <Link to={paths.system.path}>Chi tiết</Link>
              </Button>
            </CardAction>
          </CardHeader>
          <CardContent>
            <ServiceStatusList />
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Lượt quét gần đây</CardTitle>
          <CardDescription>
            5 lượt quét được tạo gần nhất, mọi cấu hình
          </CardDescription>
          <CardAction>
            <Button variant="ghost" size="sm" asChild>
              <Link to={paths.scans.path}>
                Xem tất cả
                <ArrowRightIcon data-icon="inline-end" />
              </Link>
            </Button>
          </CardAction>
        </CardHeader>
        <CardContent>
          <RecentScans />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Tiến độ quy trình</CardTitle>
          <CardDescription>
            Các bước của pipeline và trạng thái triển khai hiện tại
          </CardDescription>
        </CardHeader>
        <CardContent>
          <PipelineProgress />
        </CardContent>
      </Card>
    </>
  );
}
