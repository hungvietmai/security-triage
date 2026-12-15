import { UserCheckIcon } from "lucide-react";
import { cn } from "@/lib/utils";
import {
  VERDICT_COLUMN,
  VERDICT_UNREVIEWED,
  VERDICTS,
  type Verdict,
} from "@/features/scans/types";

// The outline tint helps tell verdicts apart; the word says it in full and text keeps the text
// colours. "False alarm" stays neutral: a person's verdict is not drawn as a "safe" state.
const OUTLINE: Record<Verdict, string> = {
  confirmed: "border-critical/70 bg-critical/[0.06]",
  false_positive: "border-muted-foreground/50 bg-muted/60",
  uncertain: "border-warning/80 bg-warning/[0.08]",
};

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
        className={cn(
          "text-xs whitespace-nowrap text-muted-foreground",
          className,
        )}
        aria-label={`${VERDICT_COLUMN}: ${VERDICT_UNREVIEWED}`}
      >
        {VERDICT_UNREVIEWED}
      </span>
    );
  return (
    <span
      role="img"
      data-verdict={verdict}
      aria-label={`${VERDICT_COLUMN}: ${VERDICTS[verdict]}`}
      className={cn(
        "inline-flex h-6 shrink-0 items-center gap-1 rounded-md border border-dashed px-2 text-xs font-medium whitespace-nowrap text-foreground",
        OUTLINE[verdict],
        className,
      )}
    >
      <UserCheckIcon aria-hidden className="size-3.5 shrink-0" />
      {VERDICTS[verdict]}
    </span>
  );
}
