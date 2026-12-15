import type { ComponentProps, ReactNode } from "react";
import { cn } from "@/lib/utils";

/**
 * A titled block of a page: header (title, description, action) above its content. `id` makes it
 * a target of `SectionNav`; `flush` lets a table run to the card's edges. It keeps the card's
 * `data-slot` names (`card`, `card-title`, `card-description`), which tests use to find a block.
 */
export function SectionCard({
  title,
  description,
  action,
  flush = false,
  headingLevel = 2,
  className,
  bodyClassName,
  children,
  ...props
}: {
  title?: ReactNode;
  description?: ReactNode;
  action?: ReactNode;
  flush?: boolean;
  headingLevel?: 2 | 3;
  bodyClassName?: string;
  children?: ReactNode;
} & Omit<ComponentProps<"section">, "title">) {
  const Heading = headingLevel === 2 ? "h2" : "h3";
  return (
    <section
      data-slot="card"
      className={cn(
        "scroll-mt-24 overflow-hidden rounded-xl bg-card text-card-foreground shadow-xs ring-1 ring-border",
        className,
      )}
      {...props}
    >
      {(title || action) && (
        <div className="flex flex-col gap-3 border-b px-4 py-3.5 sm:flex-row sm:items-start sm:justify-between sm:px-5">
          <div className="min-w-0 space-y-1">
            {title && (
              <Heading
                data-slot="card-title"
                className="text-base leading-snug font-semibold"
              >
                {title}
              </Heading>
            )}
            {description && (
              <div
                data-slot="card-description"
                className="text-sm text-muted-foreground"
              >
                {description}
              </div>
            )}
          </div>
          {action && (
            <div className="flex shrink-0 flex-wrap items-center gap-2">
              {action}
            </div>
          )}
        </div>
      )}
      <div className={cn(!flush && "p-4 sm:p-5", bodyClassName)}>
        {children}
      </div>
    </section>
  );
}
