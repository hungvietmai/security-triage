import {
  SCAN_STATE_LABELS,
  type ImpactCounts,
} from "@/features/data-management/types";
import { formatBytes } from "@/utils/format";

function Row({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="flex justify-between gap-4 py-1 text-sm">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="text-right font-medium tabular-nums">{value}</dd>
    </div>
  );
}

function files(count: number, bytes: number): string {
  return count === 0 ? "0" : `${count} (${formatBytes(bytes)})`;
}

/** Everything an action reaches: records, analysis results, reviewer verdicts and stored files. */
export function ImpactCountsList({ counts }: { counts: ImpactCounts }) {
  const byState = Object.entries(counts.scans_by_status)
    .filter(([, count]) => count > 0)
    .map(
      ([state, count]) =>
        `${SCAN_STATE_LABELS[state as keyof typeof SCAN_STATE_LABELS]} ${count}`,
    )
    .join(", ");
  return (
    <dl aria-label="Phạm vi ảnh hưởng" className="divide-y">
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
      />
      <Row
        label="Tệp lưu trữ của lượt quét (SARIF, log, JSON)"
        value={files(counts.artifact_files, counts.artifact_bytes)}
      />
      <Row
        label="Archive mã nguồn"
        value={files(counts.archives, counts.archive_bytes)}
      />
      {counts.shared_archives > 0 && (
        <Row
          label="Archive dùng chung với bản mã nguồn khác (giữ lại)"
          value={counts.shared_archives}
        />
      )}
    </dl>
  );
}
