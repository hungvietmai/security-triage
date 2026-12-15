import { Link } from "@tanstack/react-router";
import { ScanSearchIcon } from "lucide-react";
import type { ReactNode } from "react";
import { CopyButton } from "@/components/common/copy-button";
import { ToneBadge, type Tone } from "@/components/common/tone-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { paths } from "@/config/paths";
import { ScanStatusBadge } from "@/features/scans/components/scan-status-badge";
import {
  shortHash,
  snapshotName,
  snapshotStatusLabel,
  sourceKindLabel,
  type Snapshot,
} from "@/features/scans/types";
import { formatBytes } from "@/features/scans/utils/format-bytes";
import { profileName } from "@/features/scans/utils/profiles";
import { formatDateTime, formatRelative } from "@/utils/format";

// A snapshot's own state as a status tone; the label is always written out.
const STATUS_TONES: Record<string, Tone> = {
  validating: "brand",
  ready: "success",
  failed: "critical",
};

/** Why a snapshot cannot be scanned yet, or null when it can. */
function scanBlocker(snapshot: Snapshot): string | null {
  if (snapshot.status === "ready") return null;
  return snapshot.status === "failed"
    ? "Bản mã nguồn này thất bại khi tải về nên chưa quét được."
    : "Bản mã nguồn chưa sẵn sàng để quét.";
}

function LatestScan({ snapshot }: { snapshot: Snapshot }) {
  const latest = snapshot.latest_scan;
  if (!latest)
    return <span className="text-sm text-muted-foreground">Chưa quét</span>;
  const profile = profileName(latest.profile);
  return (
    <div className="min-w-0 space-y-1">
      <Link
        to={paths.scan.path}
        params={{ scanId: latest.id }}
        search={{ page: 1 }}
        className="group inline-flex max-w-full flex-wrap items-center gap-x-1.5 gap-y-1 rounded-sm text-sm"
      >
        <span className="underline decoration-muted-foreground/40 underline-offset-2 group-hover:decoration-foreground">
          Lượt quét gần nhất:
        </span>{" "}
        <ScanStatusBadge status={latest.status} />
      </Link>
      <p className="line-clamp-2 text-xs text-muted-foreground" title={profile}>
        {profile}
      </p>
      {/* Every scan of the snapshot, of every configuration and state. */}
      <p
        className="text-xs text-muted-foreground"
        title="Mọi lượt quét của bản này, mọi cấu hình và trạng thái"
      >
        <span className="tabular-nums">{snapshot.scan_count}</span> lượt quét
      </p>
    </div>
  );
}

export function SnapshotsTable({
  snapshots,
  onScan,
  renderBadges,
  renderActions,
}: {
  snapshots: Snapshot[];
  /** `opener` is the row's button, to which focus returns when the scan dialog closes. */
  onScan: (snapshot: Snapshot, opener: HTMLElement) => void;
  /** State and protection badges under the source (a slot the page fills). */
  renderBadges?: (snapshot: Snapshot) => ReactNode;
  /** Archive, trash and restore of the row (a slot the page fills). */
  renderActions?: (snapshot: Snapshot) => ReactNode;
}) {
  return (
    <Table className="[&_td]:align-top [&_td:first-child]:pl-4 sm:[&_td:first-child]:pl-5 [&_td:last-child]:pr-4 [&_th:first-child]:pl-4 sm:[&_th:first-child]:pl-5 [&_th:last-child]:pr-4">
      <TableHeader>
        <TableRow>
          <TableHead>Nguồn</TableHead>
          <TableHead>Trạng thái</TableHead>
          <TableHead className="hidden text-right xl:table-cell">Tệp</TableHead>
          <TableHead className="hidden text-right xl:table-cell">
            Kích thước
          </TableHead>
          <TableHead className="hidden xl:table-cell">Tạo lúc</TableHead>
          <TableHead className="hidden md:table-cell">Lượt quét</TableHead>
          <TableHead>
            <span className="sr-only">Hành động</span>
          </TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {snapshots.map((snapshot) => {
          const blocker = scanBlocker(snapshot);
          return (
            <TableRow key={snapshot.id}>
              <TableCell className="max-w-72 min-w-40 whitespace-normal sm:min-w-52">
                <div className="leading-snug font-medium break-all">
                  {snapshotName(snapshot)}
                </div>
                <div className="mt-1.5 flex flex-wrap items-center gap-1 empty:hidden">
                  <Badge variant="outline">
                    {sourceKindLabel(snapshot.source_kind)}
                  </Badge>
                  {renderBadges?.(snapshot)}
                </div>
                {snapshot.sha256 && (
                  <div className="mt-1.5 flex items-center gap-1 text-xs whitespace-nowrap text-muted-foreground">
                    SHA-256
                    <code
                      title={snapshot.sha256}
                      className="font-mono text-[12px] text-foreground/80"
                    >
                      {shortHash(snapshot.sha256)}
                    </code>
                    <CopyButton
                      value={snapshot.sha256}
                      label="Sao chép SHA-256"
                    />
                  </div>
                )}
              </TableCell>
              <TableCell className="whitespace-normal">
                <ToneBadge
                  tone={STATUS_TONES[snapshot.status] ?? "neutral"}
                  pulse={snapshot.status === "validating"}
                >
                  {snapshotStatusLabel(snapshot.status)}
                </ToneBadge>
                {snapshot.error_message && (
                  <p className="mt-1.5 max-w-48 text-xs break-words text-muted-foreground">
                    {snapshot.error_message}
                  </p>
                )}
              </TableCell>
              <TableCell className="hidden text-right tabular-nums xl:table-cell">
                {snapshot.file_count ?? "—"}
              </TableCell>
              <TableCell className="hidden text-right whitespace-nowrap tabular-nums xl:table-cell">
                {formatBytes(snapshot.size_bytes)}
              </TableCell>
              <TableCell className="hidden text-muted-foreground xl:table-cell">
                <Tooltip>
                  <TooltipTrigger asChild>
                    <time
                      dateTime={snapshot.created_at}
                      className="whitespace-nowrap"
                    >
                      {formatRelative(snapshot.created_at)}
                    </time>
                  </TooltipTrigger>
                  <TooltipContent>
                    {formatDateTime(snapshot.created_at)}
                  </TooltipContent>
                </Tooltip>
              </TableCell>
              <TableCell className="hidden max-w-60 min-w-44 whitespace-normal md:table-cell">
                <LatestScan snapshot={snapshot} />
              </TableCell>
              <TableCell className="whitespace-normal">
                <div className="flex w-44 flex-col items-start gap-2 sm:w-60">
                  <Button
                    size="sm"
                    variant="outline"
                    // Every row has this button: the name says which snapshot it scans.
                    aria-label={`Quét bản này: ${snapshotName(snapshot)}`}
                    disabled={blocker !== null}
                    title={blocker ?? undefined}
                    onClick={(event) => onScan(snapshot, event.currentTarget)}
                  >
                    <ScanSearchIcon data-icon="inline-start" />
                    Quét bản này
                  </Button>
                  {blocker && (
                    <p className="text-xs text-muted-foreground">{blocker}</p>
                  )}
                  {renderActions?.(snapshot)}
                </div>
              </TableCell>
            </TableRow>
          );
        })}
      </TableBody>
    </Table>
  );
}
