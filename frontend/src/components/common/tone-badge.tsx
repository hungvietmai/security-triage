import type { ComponentProps, ReactNode } from "react";
import { cn } from "@/lib/utils";

/**
 * The status tones of the design system (dataviz status palette). A tone never carries meaning
 * alone: the badge always shows a dot and a text label, and the text keeps the text colours.
 */
export type Tone =
  "neutral" | "brand" | "success" | "warning" | "serious" | "critical";

const DOT: Record<Tone, string> = {
  neutral: "bg-muted-foreground/60",
  brand: "bg-primary",
  success: "bg-success",
  warning: "bg-warning",
  serious: "bg-serious",
  critical: "bg-critical",
};

const SURFACE: Record<Tone, string> = {
  neutral: "bg-muted ring-border",
  brand: "bg-primary/10 ring-primary/25",
  success: "bg-success/10 ring-success/30",
  warning: "bg-warning/15 ring-warning/40",
  serious: "bg-serious/15 ring-serious/40",
  critical: "bg-critical/10 ring-critical/30",
};

export function StatusDot({
  tone,
  pulse = false,
  className,
}: {
  tone: Tone;
  pulse?: boolean;
  className?: string;
}) {
  return (
    <span
      aria-hidden
      className={cn("relative inline-flex size-2 shrink-0", className)}
    >
      {pulse && (
        <span
          className={cn(
            "absolute inline-flex size-full animate-ping rounded-full opacity-60 motion-reduce:hidden",
            DOT[tone],
          )}
        />
      )}
      <span
        className={cn("relative inline-flex size-2 rounded-full", DOT[tone])}
      />
    </span>
  );
}

export function ToneBadge({
  tone,
  dot = true,
  pulse = false,
  dashed = false,
  className,
  children,
  ...props
}: {
  tone: Tone;
  dot?: boolean;
  pulse?: boolean;
  /** A dashed outline marks a value that is not a judgement (e.g. tier U, not yet decided). */
  dashed?: boolean;
  children: ReactNode;
} & ComponentProps<"span">) {
  return (
    <span
      className={cn(
        "inline-flex h-6 max-w-full shrink-0 items-center gap-1.5 rounded-md px-2 text-xs font-medium whitespace-nowrap text-foreground ring-1 ring-inset",
        SURFACE[tone],
        dashed &&
          "bg-transparent ring-0 outline-1 outline-muted-foreground/50 outline-dashed",
        className,
      )}
      {...props}
    >
      {dot && <StatusDot tone={tone} pulse={pulse} />}
      <span className="truncate">{children}</span>
    </span>
  );
}
