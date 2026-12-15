import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import type { Tone } from "@/components/common/tone-badge";
import { cn } from "@/lib/utils";

const SURFACE: Record<Tone, string> = {
  neutral: "bg-card ring-border",
  brand: "bg-primary/[0.04] ring-primary/25",
  success: "bg-success/[0.05] ring-success/30",
  warning: "bg-warning/[0.07] ring-warning/45",
  serious: "bg-serious/[0.07] ring-serious/45",
  critical: "bg-critical/[0.05] ring-critical/35",
};

const ICON: Record<Tone, string> = {
  neutral: "bg-muted text-muted-foreground",
  brand: "bg-primary/10 text-primary",
  success: "bg-success/12 text-foreground",
  warning: "bg-warning/20 text-foreground",
  serious: "bg-serious/20 text-foreground",
  critical: "bg-critical/12 text-foreground",
};

/**
 * A scan's state that changes what the page can show (queued, running, no result, partial,
 * evidence missing): a tinted panel with an icon, a title and what it means. `role` passes
 * through: the scan page's panels keep the `alert` role of the alerts they replace.
 */
export function StatusPanel({
  tone,
  icon: Icon,
  spin = false,
  title,
  role,
  className,
  children,
}: {
  tone: Tone;
  icon: LucideIcon;
  /** The icon turns while work is in progress (not under reduced motion). */
  spin?: boolean;
  title: ReactNode;
  role?: "alert" | "status";
  className?: string;
  children?: ReactNode;
}) {
  return (
    <section
      role={role}
      className={cn(
        "flex gap-3 rounded-xl p-4 shadow-xs ring-1 sm:gap-4 sm:p-5",
        SURFACE[tone],
        className,
      )}
    >
      <span
        aria-hidden
        className={cn(
          "flex size-9 shrink-0 items-center justify-center rounded-lg",
          ICON[tone],
        )}
      >
        <Icon
          className={cn("size-[18px]", spin && "motion-safe:animate-spin")}
        />
      </span>
      <div className="min-w-0 flex-1 space-y-2.5">
        <h2 className="pt-1.5 text-[15px] leading-snug font-semibold">
          {title}
        </h2>
        {children && (
          <div className="space-y-2.5 text-sm leading-relaxed text-muted-foreground [&_strong]:font-medium [&_strong]:text-foreground">
            {children}
          </div>
        )}
      </div>
    </section>
  );
}
