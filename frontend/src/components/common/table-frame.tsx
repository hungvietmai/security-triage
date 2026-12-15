import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

/**
 * The frame of a data table: rounded border, tinted header row, horizontal scroll on narrow
 * screens. The `<table>` inside keeps its own semantics; this only styles around it.
 */
export function TableFrame({
  children,
  footer,
  className,
}: {
  children: ReactNode;
  footer?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "overflow-hidden rounded-xl bg-card shadow-xs ring-1 ring-border",
        "[&_th]:h-10 [&_th]:text-xs [&_th]:font-medium [&_th]:text-muted-foreground [&_thead_tr]:bg-muted/60",
        "[&_tbody_tr:last-child]:border-b-0 [&_td]:py-2.5",
        className,
      )}
    >
      {children}
      {footer && (
        <div className="flex flex-col gap-2 border-t bg-muted/30 px-4 py-2.5 text-sm sm:flex-row sm:items-center sm:justify-between">
          {footer}
        </div>
      )}
    </div>
  );
}
