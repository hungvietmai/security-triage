import { Link } from "@tanstack/react-router";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { paths } from "@/config/paths";
import { useCancelScan } from "@/features/scans/api/cancel-scan";
import { useRetryScan } from "@/features/scans/api/retry-scan";
import {
  hasNoResult,
  isScanActive,
  NO_RESULT_STATUSES,
  SCAN_STATUSES,
  type Scan,
} from "@/features/scans/types";
import { formatDateTime } from "@/utils/format";

function RetryAction({
  scan,
  onRetried,
}: {
  scan: Scan;
  onRetried: (scanId: string) => void;
}) {
  const retry = useRetryScan({
    mutationConfig: {
      meta: { handlesError: true },
      onSuccess: (accepted) => onRetried(accepted.scan_id),
    },
  });
  if (scan.retried_by)
    return (
      <Button asChild variant="outline" size="sm">
        <Link to={paths.scan.path} params={{ scanId: scan.retried_by }}>
          Mở lượt quét lại
        </Link>
      </Button>
    );
  return (
    <div className="space-y-2">
      <Button
        size="sm"
        disabled={retry.isPending}
        onClick={() => retry.mutate({ scanId: scan.id })}
      >
        {retry.isPending ? "Đang tạo lượt quét lại…" : "Quét lại"}
      </Button>
      {retry.isError && (
        <p role="alert" className="text-sm text-destructive">
          Không quét lại được: {retry.error.message}
        </p>
      )}
    </div>
  );
}

function ActiveScan({ scan }: { scan: Scan }) {
  const cancel = useCancelScan({
    mutationConfig: { meta: { handlesError: true } },
  });
  return (
    <Alert>
      <AlertTitle>
        {SCAN_STATUSES[scan.status]}: kết quả sẽ hiện khi lượt quét kết thúc
      </AlertTitle>
      <AlertDescription className="space-y-2">
        <p role="status">
          {scan.status === "queued"
            ? "Lượt quét đang chờ worker nhận. Nếu không có worker nào sẵn sàng, lượt quét sẽ kết thúc ở trạng thái thất bại sau một thời gian giới hạn."
            : `Worker ${scan.worker ?? "chưa ghi nhận"} đang chạy lượt quét${
                scan.lease_expires_at
                  ? `; tín hiệu sống phải được gia hạn trước ${formatDateTime(scan.lease_expires_at)}, nếu không lượt quét bị coi là gián đoạn`
                  : ""
              }.`}{" "}
          Trang tự cập nhật mỗi 3 giây.
        </p>
        <Button
          variant="outline"
          size="sm"
          disabled={cancel.isPending}
          onClick={() => cancel.mutate({ scanId: scan.id })}
        >
          {cancel.isPending ? "Đang hủy…" : "Hủy lượt quét"}
        </Button>
        {cancel.isError && (
          <p role="alert" className="text-sm text-destructive">
            Không hủy được: {cancel.error.message}
          </p>
        )}
      </AlertDescription>
    </Alert>
  );
}

/** Where the scan is in its life: still running (cancel), or ended without a result (retry). */
export function ScanLifecycle({
  scan,
  onRetried,
}: {
  scan: Scan;
  onRetried: (scanId: string) => void;
}) {
  return (
    <>
      {scan.retry_of && (
        <p className="text-sm text-muted-foreground">
          Lượt quét này chạy lại lượt{" "}
          <Link
            className="underline"
            to={paths.scan.path}
            params={{ scanId: scan.retry_of }}
          >
            {scan.retry_of}
          </Link>
          .
        </p>
      )}
      {isScanActive(scan.status) && <ActiveScan scan={scan} />}
      {hasNoResult(scan.status) && (
        <Alert
          variant={scan.status === "cancelled" ? "default" : "destructive"}
        >
          <AlertTitle>{NO_RESULT_STATUSES[scan.status].title}</AlertTitle>
          <AlertDescription className="space-y-2">
            <p>
              {scan.error_message ??
                scan.snapshot.error_message ??
                "Máy chủ chưa cung cấp lý do."}
            </p>
            <p>{NO_RESULT_STATUSES[scan.status].hint}</p>
            {scan.lifecycle && scan.lifecycle.state !== "active" ? (
              // The API refuses a new scan for records put away; say so instead of offering it.
              <p className="text-muted-foreground">
                Không quét lại được khi lượt quét, bản mã nguồn hay dự án đang
                được lưu trữ hoặc ở Thùng rác.
              </p>
            ) : (
              <RetryAction scan={scan} onRetried={onRetried} />
            )}
          </AlertDescription>
        </Alert>
      )}
    </>
  );
}
