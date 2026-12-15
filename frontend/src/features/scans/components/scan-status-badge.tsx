import { ToneBadge, type Tone } from "@/components/common/tone-badge";
import { SCAN_STATUSES, type ScanStatus } from "@/features/scans/types";

// A scan's state as a status tone: the label is always written out (SCAN_STATUSES).
const TONES: Record<ScanStatus, Tone> = {
  queued: "neutral",
  running: "brand",
  completed: "success",
  partial: "warning",
  failed: "critical",
  interrupted: "serious",
  cancelled: "neutral",
};

export function ScanStatusBadge({
  status,
  className,
}: {
  status: ScanStatus;
  className?: string;
}) {
  return (
    <ToneBadge
      tone={TONES[status]}
      pulse={status === "running"}
      className={className}
    >
      <span data-status={status}>{SCAN_STATUSES[status]}</span>
    </ToneBadge>
  );
}
