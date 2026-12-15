import { Link } from "@tanstack/react-router";
import { ScanSearchIcon } from "lucide-react";
import { useId } from "react";
import { QueryError } from "@/components/common/query-error";
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { paths } from "@/config/paths";
import { useScans } from "@/features/scans/api/get-scans";
import { ScanStatusBadge } from "@/features/scans/components/scan-status-badge";
import { RECENT_SCANS_COUNT, type ScanListItem } from "@/features/scans/types";
import { profileName } from "@/features/scans/utils/profiles";
import { describeSource } from "@/features/scans/utils/scan-list";
import { formatDateTime, formatRelative } from "@/utils/format";

/** The newest scans across all projects and configurations, each with its own, for the dashboard. */
export function RecentScans() {
  const scans = useScans({ page: 1, pageSize: RECENT_SCANS_COUNT });

  if (scans.isError) {
    return (
      <QueryError
        error={scans.error}
        onRetry={() => void scans.refetch()}
        retrying={scans.isFetching}
      />
    );
  }

  if (scans.isPending) {
    return (
      <div className="space-y-3">
        {Array.from({ length: 3 }, (_, index) => (
          <Skeleton key={index} className="h-11 w-full" />
        ))}
      </div>
    );
  }

  if (scans.data.items.length === 0) {
    return (
      <Empty className="py-8">
        <EmptyHeader>
          <EmptyMedia variant="icon" className="size-10 rounded-xl">
            <ScanSearchIcon />
          </EmptyMedia>
          <EmptyTitle>Chưa có lượt quét</EmptyTitle>
          <EmptyDescription>
            Lượt quét được tạo từ trang của một dự án.
          </EmptyDescription>
        </EmptyHeader>
      </Empty>
    );
  }

  return (
    // Full-bleed rows inside the dashboard card's padding.
    <ul className="-mx-4 -my-4 divide-y sm:-mx-5 sm:-my-5">
      {scans.data.items.map((scan) => (
        <RecentScan key={scan.id} scan={scan} />
      ))}
    </ul>
  );
}

function RecentScan({ scan }: { scan: ScanListItem }) {
  const source = describeSource(scan.snapshot);
  const detailsId = useId();
  return (
    <li className="relative flex items-center gap-4 px-4 py-3 transition-colors hover:bg-muted/40 sm:px-5">
      <div className="min-w-0 flex-1">
        {/* The link covers the whole row; the badge and numbers beside it stay readable. */}
        <Link
          to={paths.scan.path}
          params={{ scanId: scan.id }}
          aria-describedby={detailsId}
          className="block truncate text-sm font-medium outline-none after:absolute after:inset-0 hover:text-primary focus-visible:after:ring-2 focus-visible:after:ring-ring focus-visible:after:ring-inset"
        >
          {scan.project_name}
        </Link>
        <p
          id={detailsId}
          className="mt-0.5 flex min-w-0 items-center gap-1.5 text-xs text-muted-foreground"
        >
          <span
            className="max-w-[45%] shrink-0 truncate font-mono text-foreground/75"
            title={source.title}
          >
            {source.text}
          </span>
          <span aria-hidden>·</span>
          <span className="min-w-0 truncate">{profileName(scan.profile)}</span>
        </p>
      </div>
      <div className="flex shrink-0 flex-col items-end gap-1.5 sm:flex-row sm:items-center sm:gap-4">
        <ScanStatusBadge status={scan.status} />
        <div className="flex items-center gap-3 text-xs">
          <span className="font-medium tabular-nums sm:w-12 sm:text-right">
            {scan.counts ? `Rà ${scan.counts.review}` : "—"}
          </span>
          <time
            dateTime={scan.created_at}
            title={formatDateTime(scan.created_at)}
            className="text-muted-foreground sm:w-24 sm:text-right"
          >
            {formatRelative(scan.created_at)}
          </time>
        </div>
      </div>
    </li>
  );
}
