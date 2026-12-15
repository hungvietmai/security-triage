import { getRouteApi, Link, useNavigate } from "@tanstack/react-router";
import { PageHeader } from "@/components/common/page-header";
import { QueryError } from "@/components/common/query-error";
import { Button } from "@/components/ui/button";
import { Field, FieldLabel } from "@/components/ui/field";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { paths } from "@/config/paths";
import { LifecycleBanner } from "@/features/data-management/components/lifecycle-banner";
import { ManageDataCard } from "@/features/data-management/components/manage-data-card";
import { useImpactDialog } from "@/features/data-management/hooks/use-impact-dialog";
import { useScan } from "@/features/scans/api/get-scan";
import { CompareForm } from "@/features/scans/components/compare-form";
import { ScanFamilies } from "@/features/scans/components/scan-families";
import { ScanHeader } from "@/features/scans/components/scan-header";
import {
  IncompleteEvidenceAlert,
  PartialRunAlert,
} from "@/features/scans/components/scan-incomplete";
import { ScanLifecycle } from "@/features/scans/components/scan-lifecycle";
import { ScanPolicyCard } from "@/features/scans/components/scan-policy-card";
import { ReviewSheetCard } from "@/features/scans/components/review-sheet-card";
import { ScanReportPanel } from "@/features/scans/components/scan-report";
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
  type Disposition,
  type ReviewOrder,
} from "@/features/scans/types";
import { isApiError } from "@/lib/api-client";

const route = getRouteApi("/scans/$scanId");

export function ScanRoute() {
  const { scanId } = route.useParams();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const navigateTo = useNavigate();
  const query = useScan({ scanId });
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
  if (query.isPending) return <p role="status">Đang tải scan…</p>;
  if (query.isError)
    return isApiError(query.error, 404) ? (
      <p>Không tìm thấy scan.</p>
    ) : (
      <QueryError
        error={query.error}
        onRetry={() => void query.refetch()}
        retrying={query.isFetching}
      />
    );
  const scan = query.data;
  const scanItem = {
    kind: "scan" as const,
    id: scan.id,
    label: `lượt quét ${scan.id.slice(0, 8)}`,
  };
  return (
    <div className="space-y-6">
      <PageHeader title="Chi tiết lượt quét" description={scan.id} />
      {scan.lifecycle && (
        <LifecycleBanner
          item={scanItem}
          lifecycle={scan.lifecycle}
          onChoose={impact.open}
        />
      )}
      {impact.dialog}
      <Button asChild variant="outline">
        <Link
          to={paths.project.path}
          params={{ projectId: scan.project_id }}
          search={{ tab: "overview" }}
        >
          Về dự án
        </Link>
      </Button>
      <ScanHeader scan={scan} />
      {scan.lifecycle?.state === "active" && (
        <ManageDataCard
          item={scanItem}
          lifecycle={scan.lifecycle}
          onChoose={impact.open}
        />
      )}
      <ScanLifecycle
        scan={scan}
        onRetried={(retryId) =>
          void navigateTo({ to: paths.scan.path, params: { scanId: retryId } })
        }
      />
      {(scan.status === "completed" || scan.status === "partial") && (
        <CompareForm
          onCompare={(baselineId) =>
            void navigateTo({
              to: paths.scanCompare.path,
              params: { scanId, baselineId },
            })
          }
        />
      )}
      {/* Counts, filters and lists exist only for a finished scan with a result: zeros shown while
          a scan runs, or for a scan that stored nothing, would read as "no findings". */}
      {hasNoResult(scan.status) || isScanActive(scan.status) ? null : (
        <>
          {scan.status === "partial" && <PartialRunAlert scan={scan} />}
          <IncompleteEvidenceAlert scan={scan} />
          <ScanPolicyCard scanId={scanId} status={scan.status} />
          <ReviewSheetCard scanId={scanId} status={scan.status} />
          <ScanFamilies
            families={scan.families}
            selected={search.family}
            onSelect={(family) => updateSearch({ family, page: 1 })}
          />
          <div className="flex flex-wrap gap-2" aria-label="Số đơn vị theo mức">
            {TIERS.map((tier) => (
              <Button
                key={tier}
                variant={search.tier === tier ? "default" : "outline"}
                aria-pressed={search.tier === tier}
                onClick={() =>
                  updateSearch({
                    tier: search.tier === tier ? undefined : tier,
                    page: 1,
                  })
                }
              >
                {tier}: {scan.unit_counts[tier] ?? 0}
              </Button>
            ))}
          </div>
          {scan.review_order === "evidence" && (
            <div className="flex flex-wrap gap-2" aria-label="Thứ tự danh sách">
              {(Object.keys(REVIEW_ORDERS) as ReviewOrder[]).map((order) => {
                const active = (search.order ?? scan.review_order) === order;
                return (
                  <Button
                    key={order}
                    variant={active ? "default" : "outline"}
                    aria-pressed={active}
                    onClick={() =>
                      updateSearch({
                        order: order === scan.review_order ? undefined : order,
                        page: 1,
                      })
                    }
                  >
                    {REVIEW_ORDERS[order]}
                  </Button>
                );
              })}
            </div>
          )}
          <div className="flex flex-wrap gap-2" aria-label="Danh sách">
            {(Object.keys(DISPOSITIONS) as Disposition[]).map((list) => (
              <Button
                key={list}
                variant={search.list === list ? "default" : "outline"}
                aria-pressed={search.list === list}
                onClick={() =>
                  updateSearch({
                    list: search.list === list ? undefined : list,
                    reviewList: undefined,
                    page: 1,
                  })
                }
              >
                {DISPOSITIONS[list]}: {scan.disposition_counts[list] ?? 0}
              </Button>
            ))}
            {/* The reference list is a part of the units under review that the main list leaves
                out (the count of "Danh sách rà chính" excludes it); shown when the scan has one. */}
            {((scan.disposition_counts.reference ?? 0) > 0 ||
              search.reviewList === "reference") && (
              <Button
                variant={
                  search.reviewList === "reference" ? "default" : "outline"
                }
                aria-pressed={search.reviewList === "reference"}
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
              >
                {REVIEW_LISTS.reference}:{" "}
                {scan.disposition_counts.reference ?? 0}
              </Button>
            )}
          </div>
          <div className="flex flex-wrap gap-4">
            <Field className="w-48">
              <FieldLabel htmlFor="tier-filter">Mức ưu tiên</FieldLabel>
              <Select
                value={search.tier ?? "all"}
                onValueChange={(value) =>
                  updateSearch({
                    tier: TIERS.find((tier) => tier === value),
                    page: 1,
                  })
                }
              >
                <SelectTrigger id="tier-filter">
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
            <Field className="w-48">
              <FieldLabel htmlFor="tool-filter">Công cụ</FieldLabel>
              <Select
                value={search.tool ?? "all"}
                onValueChange={(value) =>
                  updateSearch({
                    tool: TOOLS.find((tool) => tool === value),
                    page: 1,
                  })
                }
              >
                <SelectTrigger id="tool-filter">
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
          </div>
          <p className="text-sm text-muted-foreground">
            ✓/✗ cho biết có/không có cảnh báo tại đơn vị. Thiếu kết quả công cụ
            không chứng minh mã nguồn an toàn. Đơn vị đã lọc không bị xóa: mở
            danh sách “Đã lọc” để xem lại cảnh báo gốc và lý do.
          </p>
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
          <ScanReportPanel scanId={scanId} />
          <UnitDetailSheet
            scanId={scanId}
            unitId={search.unit ?? null}
            onClose={() => selectUnit(undefined)}
          />
        </>
      )}
    </div>
  );
}
