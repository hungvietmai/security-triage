import { ExternalLinkIcon } from "lucide-react";
import { PageHeader } from "@/components/common/page-header";
import { SectionCard } from "@/components/common/section-card";
import { Button } from "@/components/ui/button";
import { env } from "@/config/env";
import {
  HealthOverview,
  RefreshHealthButton,
} from "@/features/health/components/health-overview";
import { cn } from "@/lib/utils";

const ENDPOINTS = [
  "GET /api/v1/health/live",
  "GET /api/v1/health/ready",
  "GET|POST /api/v1/projects",
  "GET /api/v1/projects/{project_id}",
  "POST /api/v1/projects/{project_id}/scans",
  "GET /api/v1/scans/{scan_id}",
  "POST /api/v1/scans/{scan_id}/cancel",
  "POST /api/v1/scans/{scan_id}/retry",
  "GET /api/v1/scans/{scan_id}/units",
  "GET /api/v1/scans/{scan_id}/units/{unit_id}",
  "GET /api/v1/scans/{scan_id}/report",
  "GET /api/v1/scans/{scan_id}/report.sarif",
  "GET /api/v1/scans/{scan_id}/compare/{baseline_id}",
];

/** One endpoint: its method set apart, then the path; the line still reads "GET /api/…". */
function Endpoint({ endpoint }: { endpoint: string }) {
  const [method, ...rest] = endpoint.split(" ");
  return (
    <li className="flex min-w-0 items-center gap-2 py-1.5">
      <span
        className={cn(
          "inline-flex h-5 w-16 shrink-0 items-center justify-center rounded text-[10px] font-semibold tracking-wide ring-1 ring-inset",
          method === "GET"
            ? "bg-muted text-foreground ring-border"
            : "bg-primary/10 text-foreground ring-primary/25",
        )}
      >
        {method}
      </span>{" "}
      <span
        className="min-w-0 truncate text-foreground/90"
        title={rest.join(" ")}
      >
        {rest.join(" ")}
      </span>
    </li>
  );
}

export function SystemRoute() {
  return (
    <>
      <PageHeader
        eyebrow="Vận hành"
        title="Hệ thống"
        description="Trạng thái các dịch vụ mà một lượt quét cần: API, cơ sở dữ liệu, hàng đợi, lưu trữ, worker và công cụ phân tích của nó. Tự kiểm tra lại mỗi 15 giây."
        actions={<RefreshHealthButton />}
      />
      <HealthOverview />
      <SectionCard
        title="Tài liệu API"
        description="Đặc tả và thử trực tiếp các endpoint"
        action={
          <Button variant="outline" size="sm" asChild>
            <a href={env.API_DOCS_URL} target="_blank" rel="noreferrer">
              Swagger
              <ExternalLinkIcon data-icon="inline-end" />
            </a>
          </Button>
        }
      >
        <ul className="grid gap-x-8 font-mono text-xs md:grid-cols-2">
          {ENDPOINTS.map((endpoint) => (
            <Endpoint key={endpoint} endpoint={endpoint} />
          ))}
        </ul>
      </SectionCard>
    </>
  );
}
