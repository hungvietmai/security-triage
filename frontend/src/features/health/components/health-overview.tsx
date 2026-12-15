import { CircleAlertIcon, InfoIcon, RotateCwIcon } from "lucide-react";
import type { ReactNode } from "react";
import { SectionCard } from "@/components/common/section-card";
import { StatusDot } from "@/components/common/tone-badge";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useLiveness } from "@/features/health/api/get-liveness";
import { useReadiness } from "@/features/health/api/get-readiness";
import { ServiceIcon } from "@/features/health/components/service-icon";
import { StatusLabel } from "@/features/health/components/status-label";
import {
  ANALYSIS_TOOLS,
  SERVICES,
  type DisplayState,
  type ServiceKey,
  type WorkerStatus,
} from "@/features/health/types";
import { serviceState } from "@/features/health/utils/service-state";
import { cn } from "@/lib/utils";
import { formatDateTime } from "@/utils/format";

/**
 * One service: its icon, name, role and state. Each is a card of its own (`data-slot="card"`),
 * which tests use to find a service's state.
 */
function ServiceCard({
  service,
  title,
  description,
  state,
}: {
  service: ServiceKey | "api";
  title: string;
  description: string;
  state: DisplayState;
}) {
  const down = state === "unavailable";
  return (
    <div
      data-slot="card"
      data-state={state}
      className={cn(
        "flex min-w-0 flex-col gap-4 rounded-xl bg-card p-4 text-card-foreground shadow-xs ring-1 ring-border",
        down && "ring-critical/45",
      )}
    >
      <div className="flex items-start gap-3">
        <ServiceIcon
          service={service}
          className={cn(down && "bg-critical/10 text-critical")}
        />
        <div className="min-w-0 space-y-0.5">
          <h3
            data-slot="card-title"
            className="text-sm leading-snug font-semibold"
          >
            {title}
          </h3>
          <p
            data-slot="card-description"
            className="text-xs leading-relaxed text-muted-foreground"
          >
            {description}
          </p>
        </div>
      </div>
      <div className="mt-auto border-t pt-3 text-sm font-medium">
        <StatusLabel state={state} />
      </div>
    </div>
  );
}

export function RefreshHealthButton() {
  const readiness = useReadiness();
  const liveness = useLiveness();
  const refreshing = readiness.isFetching || liveness.isFetching;

  return (
    <Button
      variant="outline"
      disabled={refreshing}
      onClick={() => {
        void readiness.refetch();
        void liveness.refetch();
      }}
    >
      <RotateCwIcon
        data-icon="inline-start"
        className={refreshing ? "animate-spin" : undefined}
      />
      Kiểm tra lại
    </Button>
  );
}

/** Something a scan needs is down: what, and where to look. */
function HealthAlert({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <div
      role="alert"
      className="flex gap-3 rounded-xl bg-critical/5 p-4 text-sm ring-1 ring-critical/25 ring-inset"
    >
      <span
        aria-hidden
        className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-critical/12 text-critical"
      >
        <CircleAlertIcon className="size-4" />
      </span>
      <div className="min-w-0 space-y-1 pt-1">
        <div className="leading-snug font-medium">{title}</div>
        <div className="leading-relaxed text-muted-foreground [&_code]:rounded [&_code]:bg-muted [&_code]:px-1 [&_code]:py-0.5 [&_code]:text-xs [&_code]:text-foreground">
          {children}
        </div>
      </div>
    </div>
  );
}

/** The tools each live worker found when it started: a missing tool is shown as missing. */
function WorkerTools({ workers }: { workers: WorkerStatus[] }) {
  return (
    <SectionCard
      title="Công cụ phân tích của worker"
      description="Theo kết quả kiểm tra phiên bản khi worker khởi động. Lượt quét chỉ dùng được công cụ có mặt ở đây."
      flush
    >
      {workers.length === 0 ? (
        <p className="p-4 text-sm sm:p-5">
          Không có worker nào đang báo sống: lượt quét mới sẽ đứng ở “Đang chờ”
          và kết thúc ở trạng thái thất bại nếu không worker nào nhận trong thời
          gian giới hạn.
        </p>
      ) : (
        workers.map((worker) => (
          <div key={worker.hostname} className="border-b last:border-b-0">
            <p className="flex flex-wrap items-center gap-x-2 gap-y-1 border-b bg-muted/40 px-4 py-2.5 text-sm sm:px-5">
              <StatusDot tone="success" />
              <span className="font-mono text-[13px] font-medium break-all">
                {worker.hostname}
              </span>
              {worker.seen_at && (
                <span className="text-xs text-muted-foreground">
                  · báo sống lúc {formatDateTime(worker.seen_at)}
                </span>
              )}
            </p>
            <Table
              aria-label={`Công cụ của worker ${worker.hostname}`}
              className="[&_td:first-child]:pl-4 sm:[&_td:first-child]:pl-5 [&_td:last-child]:pr-4 sm:[&_td:last-child]:pr-5 [&_th]:h-9 [&_th]:text-xs [&_th]:font-medium [&_th]:text-muted-foreground [&_th:first-child]:pl-4 sm:[&_th:first-child]:pl-5"
            >
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead className="w-32">Công cụ</TableHead>
                  <TableHead className="w-56">Có mặt</TableHead>
                  <TableHead>Dùng cho</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {ANALYSIS_TOOLS.filter(
                  (tool) => tool.key in (worker.tools ?? {}),
                ).map((tool) => {
                  const version = worker.tools?.[tool.key];
                  return (
                    <TableRow key={tool.key}>
                      <TableCell className="py-2.5 font-medium">
                        {tool.label}
                      </TableCell>
                      <TableCell className="py-2.5">
                        <span className="inline-flex items-center gap-2 tabular-nums">
                          <StatusDot tone={version ? "success" : "critical"} />
                          {version ? `có, phiên bản ${version}` : "không có"}
                        </span>
                      </TableCell>
                      <TableCell className="min-w-56 py-2.5 whitespace-normal text-muted-foreground">
                        {tool.neededBy}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>
        ))
      )}
    </SectionCard>
  );
}

/** Per-service status cards plus a banner when anything is down, then the workers' tools. */
export function HealthOverview() {
  const readiness = useReadiness();
  const liveness = useLiveness();
  const apiState: DisplayState = liveness.isPending
    ? "checking"
    : liveness.isSuccess
      ? "ok"
      : "unavailable";
  const workerDown = readiness.data?.checks.worker === "unavailable";
  const states = SERVICES.map((service) => ({
    ...service,
    state: serviceState(readiness.data, service.key, {
      pending: readiness.isPending,
      failed: readiness.isError,
    }),
  }));
  const ready = [apiState, ...states.map((service) => service.state)].filter(
    (state) => state === "ok",
  ).length;

  return (
    <>
      {readiness.isError ? (
        <HealthAlert title="Không kết nối được API">
          {readiness.error.message}
        </HealthAlert>
      ) : readiness.data?.status === "degraded" ? (
        <HealthAlert title="Một số dịch vụ không khả dụng">
          {workerDown
            ? "Không có worker quét nào đang chạy: lượt quét mới sẽ không được thực hiện. "
            : "API vẫn chạy nhưng các thao tác cần dịch vụ bị lỗi sẽ thất bại. "}
          Xem log bằng <code>docker compose logs -f api worker</code>.
        </HealthAlert>
      ) : null}

      <section aria-labelledby="services-heading" className="space-y-3">
        <div className="flex flex-col gap-1 sm:flex-row sm:flex-wrap sm:items-baseline sm:justify-between sm:gap-x-4">
          <h2 id="services-heading" className="text-base font-semibold">
            Dịch vụ{" "}
            <span className="ml-1 text-sm font-normal text-muted-foreground tabular-nums">
              {readiness.isPending
                ? "…"
                : `${ready}/${states.length + 1} sẵn sàng`}
            </span>
          </h2>
          <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <span>Kiểm tra gần nhất</span>
            <span aria-hidden>·</span>
            <span className="font-medium text-foreground tabular-nums">
              {readiness.dataUpdatedAt
                ? formatDateTime(new Date(readiness.dataUpdatedAt))
                : "Chưa có"}
            </span>
          </p>
        </div>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
          <ServiceCard
            service="api"
            title="API"
            description="FastAPI, liveness"
            state={apiState}
          />
          {states.map((service) => (
            <ServiceCard
              key={service.key}
              service={service.key}
              title={service.label}
              description={service.role}
              state={service.state}
            />
          ))}
        </div>
        <p className="flex gap-2 text-xs leading-relaxed text-muted-foreground">
          <InfoIcon aria-hidden className="mt-0.5 size-3.5 shrink-0" />
          Readiness kiểm tra truy vấn schema PostgreSQL, ping Redis, bucket S3
          và bản ghi báo sống của worker trong Redis (hết hạn sau 30 giây nếu
          worker dừng).
        </p>
      </section>

      {readiness.data && <WorkerTools workers={readiness.data.workers ?? []} />}
    </>
  );
}
