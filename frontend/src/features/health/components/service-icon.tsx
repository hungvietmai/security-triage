import {
  CpuIcon,
  DatabaseIcon,
  HardDriveIcon,
  ListTodoIcon,
  ServerIcon,
  type LucideIcon,
} from "lucide-react";
import type { ServiceKey } from "@/features/health/types";
import { cn } from "@/lib/utils";

const ICONS: Record<ServiceKey | "api", LucideIcon> = {
  api: ServerIcon,
  postgres: DatabaseIcon,
  redis: ListTodoIcon,
  storage: HardDriveIcon,
  worker: CpuIcon,
};

/** The icon of a service (the API, or a readiness check), in a small tinted square. */
export function ServiceIcon({
  service,
  className,
}: {
  service: ServiceKey | "api";
  className?: string;
}) {
  const Icon = ICONS[service];
  return (
    <span
      aria-hidden
      className={cn(
        "flex size-8 shrink-0 items-center justify-center rounded-lg bg-muted text-muted-foreground",
        className,
      )}
    >
      <Icon className="size-4" />
    </span>
  );
}
