import { Button } from "@/components/ui/button";
import { useCancelScans } from "@/features/data-management/api/cancel-scans";

/** Offered on an "active scans" blocker: cancel those scans, then the preview is asked again. */
export function CancelScansButton({ scanIds }: { scanIds: string[] }) {
  const cancel = useCancelScans({
    mutationConfig: { meta: { handlesError: true } },
  });
  return (
    <div className="mt-1 space-y-1">
      <Button
        size="sm"
        variant="outline"
        disabled={cancel.isPending || scanIds.length === 0}
        onClick={() => cancel.mutate({ scanIds })}
      >
        {cancel.isPending
          ? "Đang hủy…"
          : `Hủy lượt quét trước (${scanIds.length})`}
      </Button>
      {cancel.isError && (
        <p role="alert" className="text-xs">
          {cancel.error.message}
        </p>
      )}
    </div>
  );
}
