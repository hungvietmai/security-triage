import { StatusDot, type Tone } from "@/components/common/tone-badge";
import type { DisplayState } from "@/features/health/types";

const LABELS: Record<DisplayState, string> = {
  ok: "Sẵn sàng",
  unavailable: "Không khả dụng",
  checking: "Đang kiểm tra",
  unknown: "Không rõ",
};

// A service state as a status tone; the label is always written beside it.
const SERVICE_TONES: Record<DisplayState, Tone> = {
  ok: "success",
  unavailable: "critical",
  checking: "neutral",
  unknown: "neutral",
};

export function ServiceStatusDot({
  state,
  className,
}: {
  state: DisplayState;
  className?: string;
}) {
  return (
    <StatusDot
      tone={SERVICE_TONES[state]}
      pulse={state === "checking"}
      className={className}
    />
  );
}

export function StatusLabel({ state }: { state: DisplayState }) {
  return (
    <span className="inline-flex items-center gap-2">
      <ServiceStatusDot state={state} />
      {LABELS[state]}
    </span>
  );
}
