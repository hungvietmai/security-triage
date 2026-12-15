import type { ComponentProps, ReactNode } from "react";
import { StatusDot, type Tone } from "@/components/common/tone-badge";
import { cn } from "@/lib/utils";

/**
 * One captioned group of a filter bar. The caption is drawn for sighted users only: the group's
 * own `aria-label` names it for assistive technology (and for the tests that find a group by it).
 * Without `label` the children bring their own group (a segmented track).
 */
export function FilterGroup({
  caption,
  label,
  className,
  children,
}: {
  caption: string;
  label?: string;
  className?: string;
  children: ReactNode;
}) {
  return (
    <div className={cn("flex min-w-0 flex-col gap-1.5", className)}>
      <span aria-hidden className="text-xs font-medium text-muted-foreground">
        {caption}
      </span>
      {label ? (
        <div
          role="group"
          aria-label={label}
          className="flex flex-wrap items-center gap-1.5"
        >
          {children}
        </div>
      ) : (
        children
      )}
    </div>
  );
}

/**
 * A segmented control: one track, the pressed choice raised on it. Each choice stays a toggle
 * `<button>` with `aria-pressed`, so a press on the chosen one clears it as before.
 */
export function SegmentedTrack({
  label,
  children,
}: {
  label: string;
  children: ReactNode;
}) {
  return (
    <div
      role="group"
      aria-label={label}
      className="flex w-fit max-w-full [scrollbar-width:none] gap-1 overflow-x-auto rounded-lg bg-muted p-1 ring-1 ring-border/60 ring-inset"
    >
      {children}
    </div>
  );
}

export function SegmentedButton({
  pressed,
  label,
  count,
  className,
  ...props
}: {
  pressed: boolean;
  label: string;
  count: ReactNode;
} & Omit<ComponentProps<"button">, "children">) {
  return (
    <button
      type="button"
      aria-pressed={pressed}
      className={cn(
        "inline-flex h-8 shrink-0 items-center gap-1 rounded-md px-3 text-sm font-medium whitespace-nowrap text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/60",
        pressed && "bg-card text-foreground shadow-xs ring-1 ring-border",
        className,
      )}
      {...props}
    >
      <span>{label}:</span>{" "}
      <span
        className={cn(
          "font-semibold text-foreground tabular-nums",
          !pressed && "text-muted-foreground",
        )}
      >
        {count}
      </span>
    </button>
  );
}

/** A filter chip: a toggle with an optional status dot; the text is the whole accessible name. */
export function FilterChip({
  pressed,
  tone,
  dashed = false,
  className,
  children,
  ...props
}: {
  pressed: boolean;
  tone?: Tone;
  dashed?: boolean;
  children: ReactNode;
} & ComponentProps<"button">) {
  return (
    <button
      type="button"
      aria-pressed={pressed}
      className={cn(
        "inline-flex h-8 max-w-full shrink-0 items-center gap-1.5 rounded-md bg-card px-2.5 text-sm font-medium whitespace-nowrap text-foreground tabular-nums ring-1 ring-border transition-colors outline-none ring-inset hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring/60",
        pressed && "bg-primary/10 ring-primary/50 hover:bg-primary/15",
        className,
      )}
      {...props}
    >
      {tone &&
        (dashed ? (
          <span
            aria-hidden
            className="size-2 shrink-0 rounded-full outline-1 outline-muted-foreground/60 outline-dashed"
          />
        ) : (
          <StatusDot tone={tone} />
        ))}
      <span className="truncate">{children}</span>
    </button>
  );
}
