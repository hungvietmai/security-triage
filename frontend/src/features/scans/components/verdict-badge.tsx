import { UserCheckIcon } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import {
  VERDICT_COLUMN,
  VERDICT_UNREVIEWED,
  VERDICTS,
  type Verdict,
} from "@/features/scans/types";

/**
 * A reviewer's verdict. Drawn apart from every analysis badge (dashed outline, person icon) and
 * named as the reviewer's, so it is never read as a list, tier or evidence state. `role="img"`
 * makes the name the accessible text: an aria-label on a plain span or div is ignored by screen
 * readers, which would then read only the visible word without saying whose verdict it is.
 */
export function VerdictBadge({
  verdict,
  className,
}: {
  verdict: Verdict | null | undefined;
  className?: string;
}) {
  if (!verdict)
    return (
      <span
        role="img"
        className={cn("text-sm text-muted-foreground", className)}
        aria-label={`${VERDICT_COLUMN}: ${VERDICT_UNREVIEWED}`}
      >
        {VERDICT_UNREVIEWED}
      </span>
    );
  return (
    <Badge
      variant="outline"
      role="img"
      data-verdict={verdict}
      aria-label={`${VERDICT_COLUMN}: ${VERDICTS[verdict]}`}
      className={cn(
        "border-dashed",
        verdict === "confirmed" && "border-destructive/60 text-destructive",
        className,
      )}
    >
      <UserCheckIcon data-icon="inline-start" aria-hidden />
      {VERDICTS[verdict]}
    </Badge>
  );
}
