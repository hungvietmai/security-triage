import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

/**
 * The head of a page: an optional eyebrow above the title, a description, a row of facts (`meta`)
 * and the page's actions. Stacks on narrow screens.
 */
export function PageHeader({
  title,
  description,
  actions,
  eyebrow,
  meta,
  className,
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  eyebrow?: ReactNode;
  meta?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between",
        className,
      )}
    >
      <div className="min-w-0 space-y-1.5">
        {eyebrow && (
          <div className="text-xs font-medium tracking-wide text-primary">
            {eyebrow}
          </div>
        )}
        <h1 className="text-2xl leading-tight font-semibold tracking-tight text-balance break-words sm:text-[28px]">
          {title}
        </h1>
        {description && (
          <div className="max-w-3xl text-sm leading-relaxed text-muted-foreground">
            {description}
          </div>
        )}
        {meta && (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 pt-1 text-sm text-muted-foreground">
            {meta}
          </div>
        )}
      </div>
      {actions && (
        <div className="flex shrink-0 flex-wrap gap-2 sm:justify-end">
          {actions}
        </div>
      )}
    </div>
  );
}
