import {
  CpuIcon,
  DatabaseIcon,
  HardDriveIcon,
  ListTodoIcon,
  RotateCwIcon,
  ServerIcon,
  type LucideIcon,
} from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { useLiveness } from "@/features/health/api/get-liveness";
import { useReadiness } from "@/features/health/api/get-readiness";
import { StatusLabel } from "@/features/health/components/status-label";
import {
  ANALYSIS_TOOLS,
  SERVICES,
  type DisplayState,
  type ServiceKey,
  type WorkerStatus,
} from "@/features/health/types";
import { serviceState } from "@/features/health/utils/service-state";
import { formatDateTime } from "@/utils/format";

const ICONS: Record<ServiceKey, LucideIcon> = {
  postgres: DatabaseIcon,
  redis: ListTodoIcon,
  storage: HardDriveIcon,
  worker: CpuIcon,
};

function ServiceCard({
  icon: Icon,
  title,
  description,
  state,
}: {
  icon: LucideIcon;
  title: string;
  description: string;
  state: DisplayState;
}) {
  return (
    <Card size="sm">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Icon className="size-4 text-muted-foreground" />
          {title}
        </CardTitle>
        <CardDescription>{description}</CardDescription>
      </CardHeader>
      <CardContent className="text-sm">
        <StatusLabel state={state} />
      </CardContent>
    </Card>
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

/** The tools each live worker found when it started: a missing tool is shown as missing. */
function WorkerTools({ workers }: { workers: WorkerStatus[] }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Công cụ phân tích của worker</CardTitle>
        <CardDescription>
          Theo kết quả kiểm tra phiên bản khi worker khởi động. Lượt quét chỉ
          dùng được công cụ có mặt ở đây.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        {workers.length === 0 ? (
          <p>
            Không có worker nào đang báo sống: lượt quét mới sẽ đứng ở “Đang
            chờ” và kết thúc ở trạng thái thất bại nếu không worker nào nhận
            trong thời gian giới hạn.
          </p>
        ) : (
          workers.map((worker) => (
            <div key={worker.hostname} className="space-y-1">
              <p className="font-medium">
                {worker.hostname}
                {worker.seen_at &&
                  ` · báo sống lúc ${formatDateTime(worker.seen_at)}`}
              </p>
              <ul className="space-y-1">
                {ANALYSIS_TOOLS.filter(
                  (tool) => tool.key in (worker.tools ?? {}),
                ).map((tool) => {
                  const version = worker.tools?.[tool.key];
                  return (
                    <li key={tool.key}>
                      <span className="font-medium">{tool.label}</span>:{" "}
                      {version ? (
                        `có, phiên bản ${version}`
                      ) : (
                        <span className="text-destructive">không có</span>
                      )}{" "}
                      <span className="text-muted-foreground">
                        — {tool.neededBy}
                      </span>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))
        )}
      </CardContent>
    </Card>
  );
}

/** Per-service status cards plus a banner when anything is down. */
export function HealthOverview() {
  const readiness = useReadiness();
  const liveness = useLiveness();
  const apiState: DisplayState = liveness.isPending
    ? "checking"
    : liveness.isSuccess
      ? "ok"
      : "unavailable";
  const workerDown = readiness.data?.checks.worker === "unavailable";

  return (
    <>
      {readiness.isError ? (
        <Alert variant="destructive">
          <AlertTitle>Không kết nối được API</AlertTitle>
          <AlertDescription>{readiness.error.message}</AlertDescription>
        </Alert>
      ) : readiness.data?.status === "degraded" ? (
        <Alert variant="destructive">
          <AlertTitle>Một số dịch vụ không khả dụng</AlertTitle>
          <AlertDescription>
            {workerDown
              ? "Không có worker quét nào đang chạy: lượt quét mới sẽ không được thực hiện. "
              : "API vẫn chạy nhưng các thao tác cần dịch vụ bị lỗi sẽ thất bại. "}
            Xem log bằng <code>docker compose logs -f api worker</code>.
          </AlertDescription>
        </Alert>
      ) : null}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <ServiceCard
          icon={ServerIcon}
          title="API"
          description="FastAPI, liveness"
          state={apiState}
        />
        {SERVICES.map((service) => (
          <ServiceCard
            key={service.key}
            icon={ICONS[service.key]}
            title={service.label}
            description={service.role}
            state={serviceState(readiness.data, service.key, {
              pending: readiness.isPending,
              failed: readiness.isError,
            })}
          />
        ))}
      </div>

      {readiness.data && <WorkerTools workers={readiness.data.workers ?? []} />}

      <Card>
        <CardHeader>
          <CardTitle>Kiểm tra gần nhất</CardTitle>
          <CardDescription>
            {readiness.dataUpdatedAt
              ? formatDateTime(new Date(readiness.dataUpdatedAt))
              : "Chưa có"}
          </CardDescription>
        </CardHeader>
        <CardContent className="text-sm text-muted-foreground">
          Readiness kiểm tra truy vấn schema PostgreSQL, ping Redis, bucket S3
          và bản ghi báo sống của worker trong Redis (hết hạn sau 30 giây nếu
          worker dừng).
        </CardContent>
      </Card>
    </>
  );
}
