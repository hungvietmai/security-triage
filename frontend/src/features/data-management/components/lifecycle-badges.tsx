import { ArchiveIcon, LockIcon, Trash2Icon } from "lucide-react";
import { Badge } from "@/components/ui/badge";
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

/** "Lưu trữ" or "Thùng rác"; nothing for a record in use. */
export function StateBadge({
  lifecycle,
}: {
  lifecycle: Pick<LifecycleRead, "state" | "held_by">;
}) {
  if (lifecycle.state === "active") return null;
  const held = heldByText(lifecycle as LifecycleRead);
  return (
    <Badge
      variant={lifecycle.state === "trashed" ? "destructive" : "secondary"}
      data-state={lifecycle.state}
      title={held ?? undefined}
    >
      {lifecycle.state === "trashed" ? (
        <Trash2Icon data-icon="inline-start" />
      ) : (
        <ArchiveIcon data-icon="inline-start" />
      )}
      {STATE_LABELS[lifecycle.state]}
      {held && <span className="sr-only"> ({held})</span>}
    </Badge>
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
        <Badge
          variant="outline"
          data-protection={lifecycle.protection}
          className="cursor-default"
        >
          <LockIcon data-icon="inline-start" />
          {label}
          {reason && <span className="sr-only">: {reason}</span>}
        </Badge>
      </TooltipTrigger>
      <TooltipContent className="max-w-sm">
        {reason ?? label}. Không thể chuyển vào Thùng rác hay xóa vĩnh viễn.
      </TooltipContent>
    </Tooltip>
  );
}
