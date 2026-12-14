import { DownloadIcon, UserCheckIcon } from "lucide-react";
import { QueryError } from "@/components/common/query-error";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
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
}: {
  scanId: string;
  status: Scan["status"];
}) {
  const hasResult = status === "completed" || status === "partial";
  const query = useReviewSheet({
    scanId,
    queryConfig: { enabled: hasResult },
  });
  if (!hasResult) return null;
  return (
    <Card role="region" aria-label="Phiếu thẩm định">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <UserCheckIcon className="size-4" aria-hidden />
          Phiếu thẩm định
        </CardTitle>
        <CardDescription>{VERDICT_DISCLAIMER}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {query.isPending ? (
          <p role="status" className="text-sm text-muted-foreground">
            Đang tải phiếu thẩm định…
          </p>
        ) : query.isError ? (
          <QueryError
            error={query.error}
            title="Không tải được phiếu thẩm định"
            onRetry={() => void query.refetch()}
            retrying={query.isFetching}
          />
        ) : (
          <>
            <p className="text-sm font-medium">
              Đã thẩm định {query.data.counts.reviewed_on_review_list}/
              {query.data.counts.review_list} mục của danh sách rà chính
            </p>
            <dl
              className="flex flex-wrap gap-x-6 gap-y-2 text-sm"
              aria-label="Số kết luận theo loại"
            >
              {(Object.keys(VERDICTS) as Verdict[]).map((verdict) => (
                <div key={verdict} className="flex gap-1">
                  <dt className="text-muted-foreground">
                    {VERDICTS[verdict]}:
                  </dt>
                  <dd className="font-medium tabular-nums">
                    {query.data.counts[verdict]}
                  </dd>
                </div>
              ))}
              <div className="flex gap-1">
                <dt className="text-muted-foreground">
                  Tổng mục đã có kết luận (mọi danh sách):
                </dt>
                <dd className="font-medium tabular-nums">
                  {query.data.counts.reviewed}
                </dd>
              </div>
            </dl>
            <div className="flex flex-wrap gap-2">
              <Button
                variant="outline"
                onClick={() =>
                  saveBlob(
                    reviewSheetCsvBlob(query.data),
                    `phieu-tham-dinh-${scanId}.csv`,
                  )
                }
              >
                <DownloadIcon data-icon="inline-start" />
                Tải phiếu (CSV)
              </Button>
              <Button
                variant="outline"
                onClick={() =>
                  saveBlob(
                    reviewSheetJsonBlob(query.data),
                    `phieu-tham-dinh-${scanId}.json`,
                  )
                }
              >
                <DownloadIcon data-icon="inline-start" />
                Tải phiếu (JSON)
              </Button>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
