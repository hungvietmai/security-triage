import {
  CalendarClockIcon,
  PackageIcon,
  SlidersHorizontalIcon,
  TimerIcon,
  type LucideIcon,
} from "lucide-react";
import type { ReactNode } from "react";
import { CopyButton } from "@/components/common/copy-button";
import {
  DescriptionList,
  type DescriptionItem,
} from "@/components/common/description-list";
import { PageHeader } from "@/components/common/page-header";
import { TableFrame } from "@/components/common/table-frame";
import {
  StatusDot,
  ToneBadge,
  type Tone,
} from "@/components/common/tone-badge";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  SCAN_STATUSES,
  type Scan,
  type ScanStatus,
} from "@/features/scans/types";
import { profileName } from "@/features/scans/utils/profiles";
import { formatDateTime } from "@/utils/format";

// The tones of ScanStatusBadge. The badge is composed here because the element that holds the
// status text must carry `data-status` (tests and the polling check read it there), and
// ScanStatusBadge/ToneBadge put the text in an inner span a caller cannot mark.
const STATUS_TONES: Record<ScanStatus, Tone> = {
  queued: "neutral",
  running: "brand",
  completed: "success",
  partial: "warning",
  failed: "critical",
  interrupted: "serious",
  cancelled: "neutral",
};

function StatusBadge({ status }: { status: ScanStatus }) {
  return (
    <ToneBadge tone={STATUS_TONES[status]} pulse={status === "running"}>
      <span data-status={status}>{SCAN_STATUSES[status]}</span>
    </ToneBadge>
  );
}

const RUN_TONES: Record<string, Tone> = {
  completed: "success",
  partial: "warning",
  failed: "critical",
};

/** "4 phút 12 giây" between two instants, or null when one is missing. */
function duration(start: string | null, end: string | null) {
  if (!start || !end) return null;
  const seconds = Math.max(
    0,
    Math.round((new Date(end).getTime() - new Date(start).getTime()) / 1000),
  );
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const rest = seconds % 60;
  if (hours > 0) return `${hours} giờ ${minutes} phút`;
  if (minutes > 0) return `${minutes} phút ${rest} giây`;
  return `${rest} giây`;
}

function Meta({
  icon: Icon,
  children,
}: {
  icon: LucideIcon;
  children: ReactNode;
}) {
  return (
    <span className="inline-flex min-w-0 items-center gap-1.5">
      <Icon aria-hidden className="size-3.5 shrink-0" />
      <span className="min-w-0">{children}</span>
    </span>
  );
}

/**
 * The head of a scan's page: its state, configuration, source and time, the full scan ID (the
 * compare form asks for one) and the page's actions.
 */
export function ScanPageHeader({
  scan,
  actions,
}: {
  scan: Scan;
  actions?: ReactNode;
}) {
  const ran = duration(scan.started_at, scan.finished_at);
  return (
    <PageHeader
      eyebrow="Lượt quét"
      title="Chi tiết lượt quét"
      description={
        <span className="inline-flex max-w-full items-start gap-1.5">
          <PackageIcon aria-hidden className="mt-0.5 size-4 shrink-0" />
          {scan.snapshot.source_coordinate ? (
            <span className="font-mono text-[13px] break-all text-foreground">
              {scan.snapshot.source_coordinate}
            </span>
          ) : (
            <span>Nguồn chưa có tọa độ</span>
          )}
        </span>
      }
      meta={
        <>
          <StatusBadge status={scan.status} />
          <Meta icon={SlidersHorizontalIcon}>
            <span className="text-foreground">{profileName(scan.profile)}</span>
          </Meta>
          <Meta icon={CalendarClockIcon}>
            Tạo lúc {formatDateTime(scan.created_at)}
          </Meta>
          {ran && <Meta icon={TimerIcon}>Chạy trong {ran}</Meta>}
          <span className="inline-flex max-w-full min-w-0 items-center gap-1">
            <span className="font-mono text-xs break-all">{scan.id}</span>
            <CopyButton value={scan.id} label="Sao chép mã lượt quét" />
          </span>
        </>
      }
      actions={actions}
    />
  );
}

type ToolRun = Scan["tool_runs"][number];

// One element names the run by its tool, language and version together.
function runName(run: ToolRun) {
  return `${run.tool} · ${run.language} · phiên bản ${run.tool_version ?? "chưa ghi nhận"}`;
}

function RunStatus({ status }: { status: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <StatusDot tone={RUN_TONES[status] ?? "neutral"} />
      {status}
    </span>
  );
}

function RunNotes({ run }: { run: ToolRun }) {
  const unanalysed = run.unanalysed_files ?? [];
  if (!run.error_message && unanalysed.length === 0)
    return <span className="text-muted-foreground">—</span>;
  return (
    <div className="space-y-1">
      {run.error_message && (
        <p className="wrap-break-word text-foreground">{run.error_message}</p>
      )}
      {unanalysed.length > 0 && (
        <p className="font-mono text-xs break-all text-muted-foreground">
          Tệp không được phân tích: {unanalysed.join(", ")}
        </p>
      )}
    </div>
  );
}

/**
 * The tool runs of a scan. A scan with a result gets a table; a scan without one keeps a list,
 * so its page shows no table at all (a table there would read as an empty result).
 */
function ToolRuns({ scan }: { scan: Scan }) {
  const runs = scan.tool_runs;
  if (runs.length === 0)
    return (
      <p className="text-sm text-muted-foreground">
        {scan.status === "queued" || scan.status === "running"
          ? "Lượt chạy công cụ được ghi khi lượt quét kết thúc."
          : "Không có lượt chạy công cụ nào được ghi cho lượt quét này."}
      </p>
    );
  const key = (run: ToolRun, index: number) =>
    `${run.tool}-${run.language}-${index}`;
  if (scan.status === "completed" || scan.status === "partial")
    return (
      <TableFrame className="shadow-none [&_td]:py-1.5">
        <Table aria-label="Công cụ đã chạy">
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead className="px-4">
                Công cụ · ngôn ngữ · phiên bản
              </TableHead>
              <TableHead>Trạng thái</TableHead>
              <TableHead className="px-4">Ghi chú</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {runs.map((run, index) => (
              <TableRow key={key(run, index)}>
                <TableCell className="px-4 font-mono text-[13px] whitespace-normal">
                  {runName(run)}
                </TableCell>
                <TableCell>
                  <RunStatus status={run.status} />
                </TableCell>
                <TableCell className="max-w-md min-w-48 px-4 whitespace-normal">
                  <RunNotes run={run} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableFrame>
    );
  return (
    <ul className="divide-y rounded-xl ring-1 ring-border">
      {runs.map((run, index) => (
        <li
          key={key(run, index)}
          className="grid gap-2 px-4 py-3 text-sm sm:grid-cols-[minmax(0,1fr)_auto]"
        >
          <span className="font-mono text-[13px] break-all">
            {runName(run)}
          </span>
          <RunStatus status={run.status} />
          {(!!run.error_message || !!run.unanalysed_files?.length) && (
            <div className="sm:col-span-2">
              <RunNotes run={run} />
            </div>
          )}
        </li>
      ))}
    </ul>
  );
}

// A code-like value (ID, hash, version) is set in monospace; its placeholder stays in prose.
function code(
  label: string,
  value: string | null | undefined,
  missing: string,
): DescriptionItem {
  return value ? { label, value, mono: true } : { label, value: missing };
}

/** Provenance, versions and tool runs: what a reviewer checks to trust or reproduce the scan. */
export function ScanTechnicalDetails({ scan }: { scan: Scan }) {
  const items: DescriptionItem[] = [
    { label: "Tạo", value: formatDateTime(scan.created_at) },
    {
      label: "Bắt đầu",
      value: scan.started_at ? formatDateTime(scan.started_at) : "Chưa bắt đầu",
    },
    {
      label: "Kết thúc",
      value: scan.finished_at
        ? formatDateTime(scan.finished_at)
        : "Chưa kết thúc",
    },
    code("Nguồn", scan.snapshot.source_coordinate, "Chưa có tọa độ nguồn"),
    {
      label: "Loại nguồn",
      value: scan.snapshot.source_kind ?? "Chưa xác định",
    },
    code("Snapshot", scan.snapshot.id, "—"),
    { label: "Trạng thái snapshot", value: scan.snapshot.status },
    code("sha256", scan.snapshot.sha256, "Chưa có hash"),
    {
      label: "provenance_kind",
      value: (
        <span className="inline-flex flex-wrap items-center gap-2">
          {scan.snapshot.provenance_kind ?? "Chưa xác định"}
          {scan.snapshot.provenance_kind === "tofu" && (
            <ToneBadge tone="neutral" dot={false}>
              tin lần tải đầu
            </ToneBadge>
          )}
        </span>
      ),
    },
    code("Profile", scan.profile, "Chưa ghi nhận"),
    code("Phiên bản bộ gộp", scan.reconciler_version, "Chưa ghi nhận"),
    code("Phiên bản chính sách", scan.policy_version, "Chưa ghi nhận"),
  ];
  return (
    <div className="space-y-6">
      <div className="space-y-3">
        <h3 className="text-sm font-semibold">Thông tin scan</h3>
        <DescriptionList items={items} columns={3} />
      </div>
      <div className="space-y-3 border-t pt-5">
        <h3 className="text-sm font-semibold">Công cụ đã chạy</h3>
        <ToolRuns scan={scan} />
      </div>
    </div>
  );
}
