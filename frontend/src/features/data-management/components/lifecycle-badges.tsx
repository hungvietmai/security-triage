import { ArchiveIcon, LockIcon, Trash2Icon } from "lucide-react";
import { ToneBadge } from "@/components/common/tone-badge";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import {
  PROTECTION_LABELS,
  STATE_LABELS,
  type LifecycleRead,
} from "@/features/data-management/types";
import { heldByText } from "@/features/data-management/utils/lifecycle";

// The icon carries the state beside its label (in place of the tone's dot); it sits in the
// badge's text run, so the label stays the element's own text.
const ICON = "mr-1 inline size-3 -translate-y-px align-middle";

/** "Lưu trữ" or "Thùng rác"; nothing for a record in use. */
export function StateBadge({
  lifecycle,
}: {
  lifecycle: Pick<LifecycleRead, "state" | "held_by">;
}) {
  if (lifecycle.state === "active") return null;
  const held = heldByText(lifecycle as LifecycleRead);
  const trashed = lifecycle.state === "trashed";
  return (
    <ToneBadge
      tone={trashed ? "critical" : "neutral"}
      dot={false}
      data-state={lifecycle.state}
      title={held ?? undefined}
    >
      {trashed ? (
        <Trash2Icon aria-hidden className={`${ICON} text-critical`} />
      ) : (
        <ArchiveIcon aria-hidden className={`${ICON} text-muted-foreground`} />
      )}
      {STATE_LABELS[lifecycle.state]}
      {held && <span className="sr-only"> ({held})</span>}
    </ToneBadge>
  );
}

/** The project's protection, with its reason also as screen-reader text. */
export function ProtectionBadge({
  lifecycle,
}: {
  lifecycle: Pick<LifecycleRead, "protection" | "protection_reason">;
}) {
  if (!lifecycle.protection) return null;
  const label = PROTECTION_LABELS[lifecycle.protection];
  const reason = lifecycle.protection_reason;
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <ToneBadge
          tone="brand"
          dot={false}
          data-protection={lifecycle.protection}
          className="cursor-default"
        >
          <LockIcon aria-hidden className={`${ICON} text-primary`} />
          {label}
          {reason && <span className="sr-only">: {reason}</span>}
        </ToneBadge>
      </TooltipTrigger>
      <TooltipContent className="max-w-sm">
        {reason ?? label}. Không thể chuyển vào Thùng rác hay xóa vĩnh viễn.
      </TooltipContent>
    </Tooltip>
  );
}
