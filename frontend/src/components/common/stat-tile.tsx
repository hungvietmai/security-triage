import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import type { Tone } from "@/components/common/tone-badge";
import { cn } from "@/lib/utils";

const ICON_SURFACE: Record<Tone, string> = {
  neutral: "bg-muted text-muted-foreground",
  brand: "bg-primary/10 text-primary",
  success: "bg-success/12 text-foreground",
  warning: "bg-warning/18 text-foreground",
  serious: "bg-serious/18 text-foreground",
  critical: "bg-critical/12 text-foreground",
};

/**
 * One headline number with its label (a stat tile, not a chart). The number uses tabular figures;
 * `hint` and `footer` hold the explanation and any links. It keeps the card's `data-slot` names
 * (`card`, `card-description` for the label, `card-title` for the number), which tests and the
 * full-stack specs use to find a tile.
 */
export function StatTile({
  label,
  value,
  icon: Icon,
  tone = "brand",
  hint,
  footer,
  emphasis = false,
  className,
}: {
  label: ReactNode;
  value: ReactNode;
  icon?: LucideIcon;
  tone?: Tone;
  hint?: ReactNode;
  footer?: ReactNode;
  /** The tile the page is about: a brand ring draws the eye to it. */
  emphasis?: boolean;
  className?: string;
}) {
  return (
    <div
      data-slot="card"
      className={cn(
        "flex min-w-0 flex-col gap-3 rounded-xl bg-card p-4 text-card-foreground shadow-xs ring-1 ring-border",
        emphasis && "ring-2 ring-primary/40",
        className,
      )}
    >
      <div className="flex items-start justify-between gap-3">
        <div
          data-slot="card-description"
          className="min-w-0 text-sm leading-snug font-medium text-muted-foreground"
        >
          {label}
        </div>
        {Icon && (
          <span
            aria-hidden
            className={cn(
              "flex size-8 shrink-0 items-center justify-center rounded-lg",
              ICON_SURFACE[tone],
            )}
          >
            <Icon className="size-4" />
          </span>
        )}
      </div>
      <div
        data-slot="card-title"
        className="text-3xl leading-none font-semibold tracking-tight tabular-nums"
      >
        {value}
      </div>
      {hint && (
        <div className="text-xs leading-relaxed text-muted-foreground">
          {hint}
        </div>
      )}
      {footer && (
        <div className="mt-auto space-y-1 border-t pt-3 text-xs">{footer}</div>
      )}
    </div>
  );
}
