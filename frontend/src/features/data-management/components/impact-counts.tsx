import {
  SCAN_STATE_LABELS,
  type ImpactCounts,
} from "@/features/data-management/types";
import { cn } from "@/lib/utils";
import { formatBytes } from "@/utils/format";

/**
 * One count. Records are tiles in a grid; stored files (long labels, sizes) take a full row with
 * the value at its end. Either way the term and its value sit in one box (`dt` then `dd`).
 */
function Row({
  label,
  value,
  wide = false,
}: {
  label: string;
  value: string | number;
  wide?: boolean;
}) {
  const none = value === 0 || value === "0";
  return (
    <div
      className={cn(
        "min-w-0 rounded-lg bg-muted/45 px-3 py-2 ring-1 ring-border/70 ring-inset",
        wide
          ? "col-span-full flex items-baseline justify-between gap-4"
          : "space-y-0.5",
      )}
    >
      <dt className="text-xs leading-snug text-muted-foreground">{label}</dt>
      <dd
        className={cn(
          "font-semibold tabular-nums",
          wide ? "shrink-0 text-right text-sm" : "text-base",
          none && "font-normal text-muted-foreground",
        )}
      >
        {value}
      </dd>
    </div>
  );
}

function files(count: number, bytes: number): string {
  return count === 0 ? "0" : `${count} (${formatBytes(bytes)})`;
}

/**
 * Everything an action reaches: records, analysis results, reviewer verdicts and stored files.
 * For a permanent deletion also the files in the scan folders that no record names (attempts that
 * failed before recording them), or that such files may exist when the API could not count them.
 */
export function ImpactCountsList({
  counts,
  purge = false,
}: {
  counts: ImpactCounts;
  purge?: boolean;
}) {
  const byState = Object.entries(counts.scans_by_status)
    .filter(([, count]) => count > 0)
    .map(
      ([state, count]) =>
        `${SCAN_STATE_LABELS[state as keyof typeof SCAN_STATE_LABELS]} ${count}`,
    )
    .join(", ");
  return (
    <dl
      aria-label="Phạm vi ảnh hưởng"
      className="grid grid-cols-2 gap-2 sm:grid-cols-3"
    >
      {counts.projects > 0 && <Row label="Dự án" value={counts.projects} />}
      <Row label="Bản mã nguồn" value={counts.snapshots} />
      <Row
        label="Lượt quét"
        value={byState ? `${counts.scans} (${byState})` : counts.scans}
      />
      <Row label="Đơn vị cảnh báo" value={counts.units} />
      <Row label="Đánh giá ưu tiên" value={counts.assessments} />
      <Row label="Hồ sơ bằng chứng" value={counts.dossiers} />
      <Row label="Cảnh báo thô của công cụ" value={counts.findings} />
      <Row label="Lượt chạy công cụ" value={counts.tool_runs} />
      <Row label="Kết luận thẩm định" value={counts.reviews} />
      <Row
        label="Tệp SARIF"
        value={files(counts.sarif_files, counts.sarif_bytes)}
        wide
      />
      <Row
        label="Tệp lưu trữ của lượt quét (SARIF, log, JSON)"
        value={files(counts.artifact_files, counts.artifact_bytes)}
        wide
      />
      <Row
        label="Archive mã nguồn"
        value={files(counts.archives, counts.archive_bytes)}
        wide
      />
      {counts.shared_archives > 0 && (
        <Row
          label="Archive dùng chung với bản mã nguồn khác (giữ lại)"
          value={counts.shared_archives}
          wide
        />
      )}
      {purge && counts.scans > 0 && (
        <Row
          label="Tệp chưa được ghi nhận trong thư mục lượt quét (cũng bị xóa)"
          value={
            counts.unrecorded_files === null
              ? "có thể có (không đếm được)"
              : files(counts.unrecorded_files, counts.unrecorded_bytes ?? 0)
          }
          wide
        />
      )}
    </dl>
  );
}
