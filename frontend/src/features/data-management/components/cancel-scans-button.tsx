import { CircleStopIcon } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { useCancelScans } from "@/features/data-management/api/cancel-scans";

/**
 * Offered on an "active scans" blocker of data that is not protected: cancel those scans, then
 * the preview is asked again. Cancelling ends a scan without a result, so the scans are listed
 * and the user confirms first.
 */
export function CancelScansButton({ scanIds }: { scanIds: string[] }) {
  const [asking, setAsking] = useState(false);
  const cancel = useCancelScans({
    mutationConfig: {
      meta: { handlesError: true },
      onSuccess: () => setAsking(false),
    },
  });
  if (!asking)
    return (
      <div className="mt-2">
        <Button
          size="sm"
          variant="outline"
          disabled={scanIds.length === 0}
          onClick={() => setAsking(true)}
        >
          <CircleStopIcon data-icon="inline-start" />
          {`Hủy lượt quét trước (${scanIds.length})`}
        </Button>
      </div>
    );
  return (
    <div
      role="group"
      aria-label="Xác nhận hủy lượt quét"
      className="mt-2 space-y-2 rounded-lg bg-card p-3 text-foreground ring-1 ring-critical/30"
    >
      <p className="text-xs leading-relaxed">
        Hủy {scanIds.length} lượt quét dưới đây? Lượt quét bị hủy dừng lại và
        không lưu kết quả; có thể quét lại sau.
      </p>
      <ul
        // Without bullets some screen readers drop the list role: it is said explicitly.
        role="list"
        aria-label="Lượt quét sẽ bị hủy"
        className="flex flex-wrap gap-1.5 text-xs"
      >
        {scanIds.map((id) => (
          <li
            key={id}
            title={id}
            className="rounded bg-muted px-1.5 py-0.5 font-mono ring-1 ring-border"
          >
            {id.slice(0, 8)}
          </li>
        ))}
      </ul>
      <div className="flex flex-wrap gap-2">
        <Button
          size="sm"
          variant="destructive"
          disabled={cancel.isPending}
          onClick={() => cancel.mutate({ scanIds })}
        >
          {cancel.isPending
            ? "Đang hủy…"
            : `Xác nhận hủy ${scanIds.length} lượt quét`}
        </Button>
        <Button
          size="sm"
          variant="ghost"
          disabled={cancel.isPending}
          onClick={() => setAsking(false)}
        >
          Không hủy
        </Button>
      </div>
      {cancel.isError && (
        <p role="alert" className="text-xs">
          {cancel.error.message}
        </p>
      )}
    </div>
  );
}
