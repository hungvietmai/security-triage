import type { ComponentProps, ReactNode } from "react";
import { cn } from "@/lib/utils";

/**
 * A titled block of a detail sheet (the unit sheet, the SARIF sheet): a card on the sheet's
 * tinted background. `aside` sits at the right of the title.
 */
export function SheetBlock({
  title,
  aside,
  className,
  children,
  ...props
}: {
  title: ReactNode;
  aside?: ReactNode;
  children: ReactNode;
} & Omit<ComponentProps<"section">, "title">) {
  return (
    <section
      className={cn(
        "min-w-0 space-y-3 rounded-xl bg-card p-4 shadow-xs ring-1 ring-border",
        className,
      )}
      {...props}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <h3 className="text-sm leading-6 font-semibold">{title}</h3>
        {aside}
      </div>
      {children}
    </section>
  );
}

/** A sub-heading inside a block. */
export function SheetSubheading({ children }: { children: ReactNode }) {
  return (
    <h4 className="text-[13px] font-semibold text-foreground">{children}</h4>
  );
}

/** One label-value pair of a `<dl>` (the label's parent also holds the value). */
export function Detail({
  label,
  wide = false,
  mono = false,
  children,
}: {
  label: string;
  wide?: boolean;
  mono?: boolean;
  children: ReactNode;
}) {
  return (
    <div className={cn("min-w-0 space-y-0.5", wide && "sm:col-span-full")}>
      <dt className="text-xs font-medium text-muted-foreground">{label}</dt>
      <dd
        className={cn(
          "text-sm break-words",
          mono && "font-mono text-xs break-all",
        )}
      >
        {children}
      </dd>
    </div>
  );
}

/** Raw JSON or code: monospace, framed, scrolling inside its own box. */
export function CodeFrame({ className, ...props }: ComponentProps<"pre">) {
  return (
    <pre
      className={cn(
        "max-h-96 overflow-auto rounded-lg bg-muted/60 p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap ring-1 ring-border",
        className,
      )}
      {...props}
    />
  );
}
