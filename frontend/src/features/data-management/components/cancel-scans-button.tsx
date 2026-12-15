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
      <div className="mt-1">
        <Button
          size="sm"
          variant="outline"
          disabled={scanIds.length === 0}
          onClick={() => setAsking(true)}
        >
          {`Hủy lượt quét trước (${scanIds.length})`}
        </Button>
      </div>
    );
  return (
    <div
      role="group"
      aria-label="Xác nhận hủy lượt quét"
      className="mt-1 space-y-2 rounded-md border border-destructive/40 p-2 text-foreground"
    >
      <p className="text-xs">
        Hủy {scanIds.length} lượt quét dưới đây? Lượt quét bị hủy dừng lại và
        không lưu kết quả; có thể quét lại sau.
      </p>
      <ul aria-label="Lượt quét sẽ bị hủy" className="list-disc pl-5 text-xs">
        {scanIds.map((id) => (
          <li key={id} title={id} className="font-mono">
            {id.slice(0, 8)}
          </li>
        ))}
      </ul>
      <div className="flex gap-2">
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
        <p role="alert" className="text-xs text-destructive">
          {cancel.error.message}
        </p>
      )}
    </div>
  );
}
