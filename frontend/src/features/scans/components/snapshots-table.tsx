import { Link } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { CopyButton } from "@/components/common/copy-button";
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
import { paths } from "@/config/paths";
import {
  SCAN_STATUSES,
  shortHash,
  snapshotName,
  snapshotStatusLabel,
  sourceKindLabel,
  type Snapshot,
} from "@/features/scans/types";
import { formatBytes } from "@/features/scans/utils/format-bytes";
import { profileName } from "@/features/scans/utils/profiles";
import { formatDateTime } from "@/utils/format";

/** Why a snapshot cannot be scanned yet, or null when it can. */
function scanBlocker(snapshot: Snapshot): string | null {
  if (snapshot.status === "ready") return null;
  return snapshot.status === "failed"
    ? "Bản mã nguồn này thất bại khi tải về nên chưa quét được."
    : "Bản mã nguồn chưa sẵn sàng để quét.";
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
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Nguồn</TableHead>
          <TableHead>Trạng thái</TableHead>
          <TableHead className="text-right">Tệp</TableHead>
          <TableHead className="text-right">Kích thước</TableHead>
          <TableHead>SHA-256</TableHead>
          <TableHead>Tạo lúc</TableHead>
          <TableHead>Lượt quét</TableHead>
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
              <TableCell className="max-w-64">
                <div className="font-medium break-all">
                  {snapshotName(snapshot)}
                </div>
                <Badge variant="outline">
                  {sourceKindLabel(snapshot.source_kind)}
                </Badge>
                {renderBadges?.(snapshot)}
              </TableCell>
              <TableCell>
                {snapshotStatusLabel(snapshot.status)}
                {snapshot.error_message && (
                  <p className="max-w-56 text-xs text-muted-foreground">
                    {snapshot.error_message}
                  </p>
                )}
              </TableCell>
              <TableCell className="text-right tabular-nums">
                {snapshot.file_count ?? "—"}
              </TableCell>
              <TableCell className="text-right tabular-nums">
                {formatBytes(snapshot.size_bytes)}
              </TableCell>
              <TableCell>
                {snapshot.sha256 ? (
                  <span className="inline-flex items-center gap-1">
                    <code title={snapshot.sha256}>
                      {shortHash(snapshot.sha256)}
                    </code>
                    <CopyButton
                      value={snapshot.sha256}
                      label="Sao chép SHA-256"
                    />
                  </span>
                ) : (
                  "—"
                )}
              </TableCell>
              <TableCell>{formatDateTime(snapshot.created_at)}</TableCell>
              <TableCell>
                {snapshot.latest_scan ? (
                  <>
                    {/* Every scan of the snapshot, of every configuration and state. */}
                    <span
                      className="tabular-nums"
                      title="Mọi lượt quét của bản này, mọi cấu hình và trạng thái"
                    >
                      {snapshot.scan_count}
                    </span>
                    {" · "}
                    <Link
                      to={paths.scan.path}
                      params={{ scanId: snapshot.latest_scan.id }}
                      search={{ page: 1 }}
                      className="underline underline-offset-2"
                    >
                      Lượt quét gần nhất:{" "}
                      {SCAN_STATUSES[snapshot.latest_scan.status]}
                    </Link>
                    <p className="max-w-56 text-xs text-muted-foreground">
                      {profileName(snapshot.latest_scan.profile)}
                    </p>
                  </>
                ) : (
                  <span className="text-muted-foreground">Chưa quét</span>
                )}
              </TableCell>
              <TableCell>
                <Button
                  size="sm"
                  variant="outline"
                  // Every row has this button: the name says which snapshot it scans.
                  aria-label={`Quét bản này: ${snapshotName(snapshot)}`}
                  disabled={blocker !== null}
                  title={blocker ?? undefined}
                  onClick={(event) => onScan(snapshot, event.currentTarget)}
                >
                  Quét bản này
                </Button>
                {blocker && (
                  <p className="max-w-40 text-xs text-muted-foreground">
                    {blocker}
                  </p>
                )}
                {renderActions && (
                  <div className="pt-2">{renderActions(snapshot)}</div>
                )}
              </TableCell>
            </TableRow>
          );
        })}
      </TableBody>
    </Table>
  );
}
