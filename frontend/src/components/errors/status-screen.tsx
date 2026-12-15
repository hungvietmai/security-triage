import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

/**
 * A page that has nothing to show but a state: not found, or an error. Centred, with the icon, an
 * optional code above the title, the explanation and the ways back. It holds no router parts, so
 * the app-level fallback (outside the router) can use it too.
 */
export function StatusScreen({
  icon: Icon,
  critical = false,
  code,
  title,
  description,
  details,
  actions,
  className,
  role,
}: {
  icon: LucideIcon;
  /** An error: the icon takes the critical tone (the text keeps text colours). */
  critical?: boolean;
  code?: ReactNode;
  title: ReactNode;
  description?: ReactNode;
  /** Technical detail (an error message, a path), set apart in a monospace box. */
  details?: ReactNode;
  actions?: ReactNode;
  className?: string;
  role?: "alert";
}) {
  return (
    <div
      role={role}
      className={cn(
        "mx-auto flex w-full max-w-xl flex-1 flex-col items-center justify-center gap-6 px-4 py-16 text-center",
        className,
      )}
    >
      <span
        aria-hidden
        className={cn(
          "flex size-14 items-center justify-center rounded-2xl shadow-xs ring-1",
          critical
            ? "bg-critical/10 text-critical ring-critical/25"
            : "bg-card text-primary ring-border",
        )}
      >
        <Icon className="size-6" />
      </span>
      <div className="space-y-2">
        {code && (
          <p className="font-mono text-xs font-medium tracking-[0.2em] text-primary">
            {code}
          </p>
        )}
        <h1 className="text-2xl font-semibold tracking-tight text-balance">
          {title}
        </h1>
        {description && (
          <p className="text-sm leading-relaxed text-pretty text-muted-foreground">
            {description}
          </p>
        )}
      </div>
      {details && (
        <div className="w-fit max-w-full rounded-lg bg-muted/60 px-3 py-2 text-left font-mono text-xs leading-relaxed break-words text-muted-foreground ring-1 ring-border sm:max-w-md">
          {details}
        </div>
      )}
      {actions && (
        <div className="flex flex-wrap items-center justify-center gap-2">
          {actions}
        </div>
      )}
    </div>
  );
}
