import { Link } from "@tanstack/react-router";
import {
  CircleSlashIcon,
  ClockIcon,
  Loader2Icon,
  OctagonXIcon,
  RotateCcwIcon,
  UnplugIcon,
} from "lucide-react";
import type { Tone } from "@/components/common/tone-badge";
import { Button } from "@/components/ui/button";
import { paths } from "@/config/paths";
import { useCancelScan } from "@/features/scans/api/cancel-scan";
import { useRetryScan } from "@/features/scans/api/retry-scan";
import { StatusPanel } from "@/features/scans/components/status-panel";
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
        {retry.isPending ? (
          <Loader2Icon data-icon="inline-start" className="animate-spin" />
        ) : (
          <RotateCcwIcon data-icon="inline-start" />
        )}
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
  const running = scan.status === "running";
  return (
    <StatusPanel
      role="alert"
      tone={running ? "brand" : "neutral"}
      icon={running ? Loader2Icon : ClockIcon}
      spin={running}
      title={`${SCAN_STATUSES[scan.status]}: kết quả sẽ hiện khi lượt quét kết thúc`}
    >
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
    </StatusPanel>
  );
}

const NO_RESULT_LOOK: Record<
  keyof typeof NO_RESULT_STATUSES,
  { tone: Tone; icon: typeof OctagonXIcon }
> = {
  failed: { tone: "critical", icon: OctagonXIcon },
  interrupted: { tone: "serious", icon: UnplugIcon },
  cancelled: { tone: "neutral", icon: CircleSlashIcon },
};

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
        <p className="flex flex-wrap items-center gap-x-1.5 text-sm text-muted-foreground">
          <RotateCcwIcon aria-hidden className="size-3.5" />
          Lượt quét này chạy lại lượt{" "}
          <Link
            className="font-mono text-xs text-primary underline-offset-2 hover:underline"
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
        <StatusPanel
          role="alert"
          tone={NO_RESULT_LOOK[scan.status].tone}
          icon={NO_RESULT_LOOK[scan.status].icon}
          title={NO_RESULT_STATUSES[scan.status].title}
        >
          <p className="rounded-lg bg-card px-3 py-2 font-mono text-[13px] break-words text-foreground ring-1 ring-border">
            {scan.error_message ??
              scan.snapshot.error_message ??
              "Máy chủ chưa cung cấp lý do."}
          </p>
          <p>{NO_RESULT_STATUSES[scan.status].hint}</p>
          {scan.lifecycle && scan.lifecycle.state !== "active" ? (
            // The API refuses a new scan for records put away; say so instead of offering it.
            <p>
              Không quét lại được khi lượt quét, bản mã nguồn hay dự án đang
              được lưu trữ hoặc ở Thùng rác.
            </p>
          ) : (
            <RetryAction scan={scan} onRetried={onRetried} />
          )}
        </StatusPanel>
      )}
    </>
  );
}
