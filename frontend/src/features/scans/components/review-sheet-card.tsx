import { DownloadIcon, UserCheckIcon } from "lucide-react";
import { QueryError } from "@/components/common/query-error";
import { SectionCard } from "@/components/common/section-card";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { useReviewSheet } from "@/features/scans/api/get-review-sheet";
import {
  VERDICT_DISCLAIMER,
  VERDICTS,
  type Scan,
  type Verdict,
} from "@/features/scans/types";
import {
  reviewSheetCsvBlob,
  reviewSheetJsonBlob,
  saveBlob,
} from "@/features/scans/utils/reviews";

/**
 * The scan's review sheet: how much of the main review list a reviewer has concluded on, the
 * verdicts by kind, and the sheet as CSV or JSON. Shown only for a scan that holds a result.
 */
export function ReviewSheetCard({
  scanId,
  status,
  id,
}: {
  scanId: string;
  status: Scan["status"];
  id?: string;
}) {
  const hasResult = status === "completed" || status === "partial";
  const query = useReviewSheet({
    scanId,
    queryConfig: { enabled: hasResult },
  });
  if (!hasResult) return null;
  const data = query.data;
  const share =
    data && data.counts.review_list > 0
      ? data.counts.reviewed_on_review_list / data.counts.review_list
      : 0;
  return (
    <SectionCard
      id={id}
      className="scroll-mt-28"
      role="region"
      aria-label="Phiếu thẩm định"
      title={
        <span className="flex items-center gap-2">
          <span
            aria-hidden
            className="flex size-6 items-center justify-center rounded-md bg-primary/10 text-primary"
          >
            <UserCheckIcon className="size-3.5" />
          </span>
          Phiếu thẩm định
        </span>
      }
      description={VERDICT_DISCLAIMER}
      action={
        data && (
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={() =>
                saveBlob(
                  reviewSheetCsvBlob(data),
                  `phieu-tham-dinh-${scanId}.csv`,
                )
              }
            >
              <DownloadIcon data-icon="inline-start" />
              Tải phiếu (CSV)
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() =>
                saveBlob(
                  reviewSheetJsonBlob(data),
                  `phieu-tham-dinh-${scanId}.json`,
                )
              }
            >
              <DownloadIcon data-icon="inline-start" />
              Tải phiếu (JSON)
            </Button>
          </>
        )
      }
    >
      {query.isPending ? (
        <div className="space-y-2">
          <p role="status" className="text-sm text-muted-foreground">
            Đang tải phiếu thẩm định…
          </p>
          <Skeleton className="h-2 w-full" />
        </div>
      ) : query.isError ? (
        <QueryError
          error={query.error}
          title="Không tải được phiếu thẩm định"
          onRetry={() => void query.refetch()}
          retrying={query.isFetching}
        />
      ) : (
        <div className="space-y-4">
          <div className="space-y-2">
            <p className="text-sm font-medium">
              Đã thẩm định {query.data.counts.reviewed_on_review_list}/
              {query.data.counts.review_list} mục của danh sách rà chính
            </p>
            <span
              aria-hidden
              className="block h-1.5 overflow-hidden rounded-full bg-muted"
            >
              <span
                className="block h-full rounded-full bg-primary"
                style={{ width: `${Math.round(share * 100)}%` }}
              />
            </span>
          </div>
          <dl
            className="grid gap-2 text-sm sm:grid-cols-2 lg:grid-cols-4"
            aria-label="Số kết luận theo loại"
          >
            {(Object.keys(VERDICTS) as Verdict[]).map((verdict) => (
              <div
                key={verdict}
                className="flex items-baseline justify-between gap-2 rounded-lg border border-dashed px-3 py-2"
              >
                <dt className="text-muted-foreground">{VERDICTS[verdict]}:</dt>
                <dd className="font-semibold tabular-nums">
                  {query.data.counts[verdict]}
                </dd>
              </div>
            ))}
            <div className="flex items-baseline justify-between gap-2 rounded-lg bg-muted/60 px-3 py-2">
              <dt className="text-muted-foreground">
                Tổng mục đã có kết luận (mọi danh sách):
              </dt>
              <dd className="font-semibold tabular-nums">
                {query.data.counts.reviewed}
              </dd>
            </div>
          </dl>
        </div>
      )}
    </SectionCard>
  );
}
