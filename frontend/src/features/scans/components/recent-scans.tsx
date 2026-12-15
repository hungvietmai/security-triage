import { Link } from "@tanstack/react-router";
import { QueryError } from "@/components/common/query-error";
import { Badge } from "@/components/ui/badge";
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
} from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { paths } from "@/config/paths";
import { useScans } from "@/features/scans/api/get-scans";
import { RECENT_SCANS_COUNT, SCAN_STATUSES } from "@/features/scans/types";
import { profileName } from "@/features/scans/utils/profiles";
import { describeSource } from "@/features/scans/utils/scan-list";
import { formatRelative } from "@/utils/format";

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
          <Skeleton key={index} className="h-10 w-full" />
        ))}
      </div>
    );
  }

  if (scans.data.items.length === 0) {
    return (
      <Empty className="py-8">
        <EmptyHeader>
          <EmptyTitle>Chưa có lượt quét</EmptyTitle>
          <EmptyDescription>
            Lượt quét được tạo từ trang của một dự án.
          </EmptyDescription>
        </EmptyHeader>
      </Empty>
    );
  }

  return (
    <ul className="divide-y">
      {scans.data.items.map((scan) => {
        const source = describeSource(scan.snapshot);
        return (
          <li
            key={scan.id}
            className="flex flex-wrap items-center gap-x-4 gap-y-1 py-2"
          >
            <Link
              to={paths.scan.path}
              params={{ scanId: scan.id }}
              className="min-w-0 flex-1 truncate text-sm font-medium hover:underline"
            >
              {scan.project_name}
              <span className="ml-2 font-mono text-xs font-normal text-muted-foreground">
                {source.text}
              </span>
              <span className="block truncate text-xs font-normal text-muted-foreground">
                {profileName(scan.profile)}
              </span>
            </Link>
            <Badge variant="outline" data-status={scan.status}>
              {SCAN_STATUSES[scan.status]}
            </Badge>
            <span className="w-24 text-right text-xs text-muted-foreground tabular-nums">
              {scan.counts ? `Rà ${scan.counts.review}` : "—"}
            </span>
            <time
              dateTime={scan.created_at}
              className="w-24 text-right text-xs text-muted-foreground"
            >
              {formatRelative(scan.created_at)}
            </time>
          </li>
        );
      })}
    </ul>
  );
}
