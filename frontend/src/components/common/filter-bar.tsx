import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

/**
 * One row of filters above a list: controls wrap on narrow screens, `end` holds what belongs to the
 * right (a count, a reset, a toggle).
 */
export function FilterBar({
  children,
  end,
  className,
  ...props
}: {
  children: ReactNode;
  end?: ReactNode;
  className?: string;
  "aria-label"?: string;
}) {
  return (
    <div
      role={props["aria-label"] ? "group" : undefined}
      aria-label={props["aria-label"]}
      className={cn(
        "flex flex-col gap-3 rounded-xl bg-card p-3 shadow-xs ring-1 ring-border sm:p-4 lg:flex-row lg:items-end lg:justify-between",
        className,
      )}
    >
      <div className="flex min-w-0 flex-1 flex-wrap items-end gap-3">
        {children}
      </div>
      {end && (
        <div className="flex shrink-0 flex-wrap items-center gap-3">{end}</div>
      )}
    </div>
  );
}
