import { getRouteApi, Link, useNavigate } from "@tanstack/react-router";
import { ArrowLeftIcon, DownloadIcon, SearchXIcon, XIcon } from "lucide-react";
import { StatusScreen } from "@/components/errors/status-screen";
import { useMemo } from "react";
import { FilterBar } from "@/components/common/filter-bar";
import { PageHeader } from "@/components/common/page-header";
import { QueryError } from "@/components/common/query-error";
import { SectionCard } from "@/components/common/section-card";
import { TIER_TONES } from "@/features/scans/utils/tier-tones";
import { SectionNav, type SectionLink } from "@/components/common/section-nav";
import { Button } from "@/components/ui/button";
import { Field, FieldLabel } from "@/components/ui/field";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { paths } from "@/config/paths";
import { LifecycleBanner } from "@/features/data-management/components/lifecycle-banner";
import { ManageDataCard } from "@/features/data-management/components/manage-data-card";
import { useImpactDialog } from "@/features/data-management/hooks/use-impact-dialog";
import { getSarifUrl } from "@/features/scans/api/get-report";
import { useScan } from "@/features/scans/api/get-scan";
import { useScanPolicy } from "@/features/scans/api/get-scan-policy";
import { CompareForm } from "@/features/scans/components/compare-form";
import {
  FilterChip,
  FilterGroup,
  SegmentedButton,
  SegmentedTrack,
} from "@/features/scans/components/filter-controls";
import {
  FamilyFilter,
  ScanFamilies,
} from "@/features/scans/components/scan-families";
import {
  ScanPageHeader,
  ScanTechnicalDetails,
} from "@/features/scans/components/scan-header";
import {
  IncompleteEvidenceAlert,
  PartialRunAlert,
} from "@/features/scans/components/scan-incomplete";
import { ScanLifecycle } from "@/features/scans/components/scan-lifecycle";
import { ScanPolicyCard } from "@/features/scans/components/scan-policy-card";
import { ReviewSheetCard } from "@/features/scans/components/review-sheet-card";
import { ScanReportPanel } from "@/features/scans/components/scan-report";
import { ScanSummary } from "@/features/scans/components/scan-summary";
import { UnitDetailSheet } from "@/features/scans/components/unit-detail-sheet";
import { UnitsTable } from "@/features/scans/components/units-table";
import {
  DISPOSITIONS,
  hasNoResult,
  isScanActive,
  REVIEW_LISTS,
  REVIEW_ORDERS,
  TIERS,
  TOOLS,
  type ReviewOrder,
} from "@/features/scans/types";
import { isApiError } from "@/lib/api-client";

const route = getRouteApi("/scans/$scanId");

// The page's sections, in page order; the nav lists those the scan has.
const SECTIONS = {
  units: "Đơn vị cảnh báo",
  families: "Nhóm CWE",
  report: "Báo cáo",
  policy: "Chính sách lọc",
  review: "Phiếu thẩm định",
  compare: "So sánh",
  data: "Quản lý dữ liệu",
  technical: "Chi tiết kỹ thuật",
} as const;
type SectionId = keyof typeof SECTIONS;

function ScanPageSkeleton() {
  return (
    <div className="space-y-6">
      <p role="status" className="text-sm text-muted-foreground">
        Đang tải scan…
      </p>
      <div className="space-y-3">
        <Skeleton className="h-4 w-24" />
        <Skeleton className="h-8 w-72" />
        <Skeleton className="h-4 w-96 max-w-full" />
      </div>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
        {Array.from({ length: 6 }, (_, index) => (
          <Skeleton key={index} className="h-24 rounded-xl" />
        ))}
      </div>
      <Skeleton className="h-64 rounded-xl" />
    </div>
  );
}

export function ScanRoute() {
  const { scanId } = route.useParams();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const navigateTo = useNavigate();
  const query = useScan({ scanId });
  const scan = query.data;
  const hasResult = scan?.status === "completed" || scan?.status === "partial";
  // The same request as the policy card's (one fetch): the nav links the card only when it shows.
  const policy = useScanPolicy({
    scanId,
    queryConfig: { enabled: hasResult },
  });
  const manageable = scan?.lifecycle?.state === "active";
  const hasFamilies = (scan?.families.length ?? 0) > 0;
  const sections = useMemo<SectionLink[]>(() => {
    const shown: Record<SectionId, boolean> = {
      units: true,
      families: hasFamilies,
      report: true,
      policy: policy.isSuccess,
      review: true,
      compare: true,
      data: manageable,
      technical: true,
    };
    return (Object.keys(SECTIONS) as SectionId[])
      .filter((id) => shown[id])
      .map((id) => ({ id, label: SECTIONS[id] }));
  }, [hasFamilies, policy.isSuccess, manageable]);
  // One impact dialog for the page: it outlives the button that opened it. After a permanent
  // deletion the page has nothing left to show: the trash is where the user came from.
  const impact = useImpactDialog((action, result) => {
    if (action === "purge" && result.done > 0)
      void navigateTo({ to: paths.trash.path, search: { page: 1 } });
  });
  // A filter change closes the open unit (`unit` in the URL, so a link can open one).
  const updateSearch = (next: Partial<typeof search>) => {
    void navigate({ search: { ...search, unit: undefined, ...next } });
  };
  // Opening or closing a unit's sheet keeps the page where it is.
  const selectUnit = (unit: string | undefined) => {
    void navigate({ search: { ...search, unit }, resetScroll: false });
  };
  if (query.isPending) return <ScanPageSkeleton />;
  if (query.isError || !scan)
    return isApiError(query.error, 404) ? (
      <StatusScreen
        icon={SearchXIcon}
        code="404"
        title="Không tìm thấy scan."
        description="Lượt quét này không tồn tại hoặc đường dẫn không đúng."
        actions={
          <Button variant="outline" asChild>
            <Link to={paths.scans.path}>
              <ArrowLeftIcon data-icon="inline-start" />
              Danh sách lượt quét
            </Link>
          </Button>
        }
      />
    ) : (
      <div className="flex flex-col gap-6">
        <PageHeader eyebrow="Lượt quét" title="Chi tiết lượt quét" />
        <QueryError
          error={query.error}
          onRetry={() => void query.refetch()}
          retrying={query.isFetching}
        />
      </div>
    );
  const scanItem = {
    kind: "scan" as const,
    id: scan.id,
    label: `lượt quét ${scan.id.slice(0, 8)}`,
  };
  // Counts, filters and lists exist only for a finished scan with a result: zeros shown while a
  // scan runs, or for a scan that stored nothing, would read as "no findings".
  const showResults = !(hasNoResult(scan.status) || isScanActive(scan.status));
  const filtered =
    search.tier !== undefined ||
    search.tool !== undefined ||
    search.list !== undefined ||
    search.reviewList !== undefined ||
    search.family !== undefined ||
    search.order !== undefined;
  const totalUnits = Object.values(scan.unit_counts).reduce(
    (sum, count) => sum + count,
    0,
  );
  const hasReference =
    (scan.disposition_counts.reference ?? 0) > 0 ||
    search.reviewList === "reference";
  const chooseList = (list: typeof search.list) =>
    updateSearch({
      list: search.list === list ? undefined : list,
      reviewList: undefined,
      page: 1,
    });

  return (
    // Inline-size containment: the wide tables never size the page; each scrolls inside its own
    // frame (the layout's <main> also has min-w-0).
    <div className="flex flex-col gap-6 [contain:inline-size]">
      <ScanPageHeader
        scan={scan}
        actions={
          <>
            <Button asChild variant="outline">
              <Link
                to={paths.project.path}
                params={{ projectId: scan.project_id }}
                search={{ tab: "overview" }}
              >
                <ArrowLeftIcon data-icon="inline-start" />
                Về dự án
              </Link>
            </Button>
            {showResults && (
              <Button asChild>
                <a
                  href={getSarifUrl(scanId)}
                  download={`scan-${scan.id}.sarif`}
                >
                  <DownloadIcon data-icon="inline-start" />
                  Tải SARIF
                </a>
              </Button>
            )}
          </>
        }
      />
      {scan.lifecycle && (
        <LifecycleBanner
          item={scanItem}
          lifecycle={scan.lifecycle}
          onChoose={impact.open}
        />
      )}
      {impact.dialog}
      <ScanLifecycle
        scan={scan}
        onRetried={(retryId) =>
          void navigateTo({ to: paths.scan.path, params: { scanId: retryId } })
        }
      />
      {showResults && (
        <>
          {scan.status === "partial" && <PartialRunAlert scan={scan} />}
          <IncompleteEvidenceAlert scan={scan} />
          <ScanSummary scan={scan} />
          <SectionNav sections={sections} />

          <section id="units" className="min-w-0 scroll-mt-28 space-y-3">
            <div className="space-y-1">
              <h2 className="text-lg leading-snug font-semibold">
                {SECTIONS.units}
              </h2>
              <p className="max-w-4xl text-sm leading-relaxed text-muted-foreground">
                ✓/✗ cho biết có/không có cảnh báo tại đơn vị. Thiếu kết quả công
                cụ không chứng minh mã nguồn an toàn. Đơn vị đã lọc không bị
                xóa: mở danh sách “Đã lọc” để xem lại cảnh báo gốc và lý do.
              </p>
            </div>
            <FilterBar
              end={
                filtered && (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() =>
                      updateSearch({
                        tier: undefined,
                        tool: undefined,
                        list: undefined,
                        reviewList: undefined,
                        family: undefined,
                        order: undefined,
                        page: 1,
                      })
                    }
                  >
                    <XIcon data-icon="inline-start" />
                    Bỏ lọc
                  </Button>
                )
              }
            >
              <FilterGroup caption="Danh sách" className="basis-full">
                <SegmentedTrack label="Danh sách">
                  <SegmentedButton
                    label="Tất cả"
                    count={totalUnits}
                    pressed={
                      search.list === undefined &&
                      search.reviewList === undefined
                    }
                    onClick={() =>
                      updateSearch({
                        list: undefined,
                        reviewList: undefined,
                        page: 1,
                      })
                    }
                  />
                  <SegmentedButton
                    label={DISPOSITIONS.review}
                    count={scan.disposition_counts.review ?? 0}
                    pressed={search.list === "review"}
                    onClick={() => chooseList("review")}
                  />
                  {/* The reference list is a part of the units under review that the main list
                      leaves out (the count of "Danh sách rà chính" excludes it); shown when the
                      scan has one. */}
                  {hasReference && (
                    <SegmentedButton
                      label={REVIEW_LISTS.reference}
                      count={scan.disposition_counts.reference ?? 0}
                      pressed={search.reviewList === "reference"}
                      onClick={() =>
                        updateSearch({
                          list: undefined,
                          reviewList:
                            search.reviewList === "reference"
                              ? undefined
                              : "reference",
                          page: 1,
                        })
                      }
                    />
                  )}
                  <SegmentedButton
                    label={DISPOSITIONS.filtered}
                    count={scan.disposition_counts.filtered ?? 0}
                    pressed={search.list === "filtered"}
                    onClick={() => chooseList("filtered")}
                  />
                  <SegmentedButton
                    label={DISPOSITIONS.out_of_scope}
                    count={scan.disposition_counts.out_of_scope ?? 0}
                    pressed={search.list === "out_of_scope"}
                    onClick={() => chooseList("out_of_scope")}
                  />
                </SegmentedTrack>
              </FilterGroup>
              <FilterGroup
                caption="Số đơn vị theo mức"
                label="Số đơn vị theo mức"
              >
                {TIERS.map((tier) => (
                  <FilterChip
                    key={tier}
                    tone={TIER_TONES[tier]}
                    dashed={tier === "U"}
                    pressed={search.tier === tier}
                    onClick={() =>
                      updateSearch({
                        tier: search.tier === tier ? undefined : tier,
                        page: 1,
                      })
                    }
                  >
                    {tier}: {scan.unit_counts[tier] ?? 0}
                  </FilterChip>
                ))}
              </FilterGroup>
              {scan.review_order === "evidence" && (
                <FilterGroup caption="Thứ tự" label="Thứ tự danh sách">
                  {(Object.keys(REVIEW_ORDERS) as ReviewOrder[]).map(
                    (order) => {
                      const active =
                        (search.order ?? scan.review_order) === order;
                      return (
                        <FilterChip
                          key={order}
                          pressed={active}
                          onClick={() =>
                            updateSearch({
                              order:
                                order === scan.review_order ? undefined : order,
                              page: 1,
                            })
                          }
                        >
                          {REVIEW_ORDERS[order]}
                        </FilterChip>
                      );
                    },
                  )}
                </FilterGroup>
              )}
              <Field className="w-40 gap-1.5">
                <FieldLabel
                  htmlFor="tier-filter"
                  className="text-xs text-muted-foreground"
                >
                  Mức ưu tiên
                </FieldLabel>
                <Select
                  value={search.tier ?? "all"}
                  onValueChange={(value) =>
                    updateSearch({
                      tier: TIERS.find((tier) => tier === value),
                      page: 1,
                    })
                  }
                >
                  <SelectTrigger id="tier-filter" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">Tất cả mức</SelectItem>
                    {TIERS.map((tier) => (
                      <SelectItem key={tier} value={tier}>
                        {tier}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
              <Field className="w-40 gap-1.5">
                <FieldLabel
                  htmlFor="tool-filter"
                  className="text-xs text-muted-foreground"
                >
                  Công cụ
                </FieldLabel>
                <Select
                  value={search.tool ?? "all"}
                  onValueChange={(value) =>
                    updateSearch({
                      tool: TOOLS.find((tool) => tool === value),
                      page: 1,
                    })
                  }
                >
                  <SelectTrigger id="tool-filter" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">Tất cả công cụ</SelectItem>
                    {TOOLS.map((tool) => (
                      <SelectItem key={tool} value={tool}>
                        {tool}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
              {hasFamilies && (
                <FilterGroup caption="Nhóm CWE" className="basis-full">
                  <FamilyFilter
                    families={scan.families}
                    selected={search.family}
                    onSelect={(family) => updateSearch({ family, page: 1 })}
                  />
                </FilterGroup>
              )}
            </FilterBar>
            <UnitsTable
              key={scanId}
              scanId={scanId}
              {...search}
              // The default table (no list chosen, no order chosen) shows the review list first (W5).
              order={
                search.order ??
                (scan.review_order === "queue" &&
                search.list === undefined &&
                search.reviewList === undefined
                  ? "placement"
                  : undefined)
              }
              onPageChange={(page) => updateSearch({ page })}
              onSelect={selectUnit}
            />
          </section>

          <ScanFamilies id="families" families={scan.families} />
          <ScanReportPanel id="report" scanId={scanId} />
          <ScanPolicyCard id="policy" scanId={scanId} status={scan.status} />
          <ReviewSheetCard id="review" scanId={scanId} status={scan.status} />
          <SectionCard
            id="compare"
            className="scroll-mt-28"
            title="So sánh với lượt mốc"
            description="Đối chiếu lượt quét này với một lượt khác của cùng bản mã nguồn: mục mới, mục đã gộp, mục bị bỏ; mỗi cảnh báo chỉ tới kết quả của nó trong report.sarif."
          >
            <CompareForm
              onCompare={(baselineId) =>
                void navigateTo({
                  to: paths.scanCompare.path,
                  params: { scanId, baselineId },
                })
              }
            />
          </SectionCard>
        </>
      )}
      {manageable && scan.lifecycle && (
        <div id="data" className="scroll-mt-28">
          <ManageDataCard
            item={scanItem}
            lifecycle={scan.lifecycle}
            onChoose={impact.open}
          />
        </div>
      )}
      <SectionCard
        id="technical"
        className="scroll-mt-28"
        title={SECTIONS.technical}
        description="Nguồn gốc mã nguồn, phiên bản bộ gộp và chính sách, các lượt chạy công cụ: những gì cần để tin hay chạy lại lượt quét."
      >
        <ScanTechnicalDetails scan={scan} />
      </SectionCard>
      {showResults && (
        <UnitDetailSheet
          scanId={scanId}
          unitId={search.unit ?? null}
          onClose={() => selectUnit(undefined)}
        />
      )}
    </div>
  );
}
