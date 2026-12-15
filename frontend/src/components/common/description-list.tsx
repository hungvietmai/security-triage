import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

export interface DescriptionItem {
  label: ReactNode;
  value: ReactNode;
  /** Code-like values (hashes, IDs, paths) use the monospace face and may break anywhere. */
  mono?: boolean;
  /** Take the full row of the grid. */
  wide?: boolean;
}

/** A label-value grid for details (a `<dl>`): one to four columns by width. */
export function DescriptionList({
  items,
  columns = 3,
  className,
}: {
  items: DescriptionItem[];
  columns?: 2 | 3 | 4;
  className?: string;
}) {
  return (
    <dl
      className={cn(
        "grid grid-cols-1 gap-x-6 gap-y-4 sm:grid-cols-2",
        columns === 3 && "lg:grid-cols-3",
        columns === 4 && "lg:grid-cols-4",
        className,
      )}
    >
      {items.map((item, index) => (
        <div
          key={index}
          className={cn("min-w-0 space-y-1", item.wide && "sm:col-span-full")}
        >
          <dt className="text-xs font-medium text-muted-foreground">
            {item.label}
          </dt>
          <dd
            className={cn(
              "text-sm",
              item.mono && "font-mono text-[13px] break-all",
            )}
          >
            {item.value}
          </dd>
        </div>
      ))}
    </dl>
  );
}
