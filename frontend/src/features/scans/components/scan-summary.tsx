import type { ReactNode } from "react";
import { StatTile } from "@/components/common/stat-tile";
import { Skeleton } from "@/components/ui/skeleton";
import { useReviewSheet } from "@/features/scans/api/get-review-sheet";
import { DISPOSITIONS, REVIEW_LISTS, type Scan } from "@/features/scans/types";

const num = (value: number) => value.toLocaleString("vi-VN");

function Tile({
  label,
  value,
  emphasis = false,
  hint,
}: {
  label: string;
  value: ReactNode;
  emphasis?: boolean;
  hint?: ReactNode;
}) {
  return (
    <StatTile
      label={label}
      value={value}
      emphasis={emphasis}
      hint={hint}
      className="gap-2 p-3.5 [&_[data-slot=card-title]]:text-2xl"
    />
  );
}

/**
 * The scan's counts at a glance. Shown only for a scan that holds a result: for any other scan a
 * zero would read as "no findings". The reviewer's progress comes from the review sheet the page
 * already asks for; it is a person's work, apart from the analysis counts.
 */
export function ScanSummary({ scan }: { scan: Scan }) {
  const sheet = useReviewSheet({ scanId: scan.id });
  const units = Object.values(scan.unit_counts).reduce(
    (sum, count) => sum + count,
    0,
  );
  const count = (key: string) => num(scan.disposition_counts[key] ?? 0);
  const counts = sheet.data?.counts;
  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
      <Tile label="Đơn vị cảnh báo" value={num(units)} />
      <Tile label={DISPOSITIONS.review} value={count("review")} emphasis />
      <Tile label={REVIEW_LISTS.reference} value={count("reference")} />
      <Tile label={DISPOSITIONS.filtered} value={count("filtered")} />
      <Tile label={DISPOSITIONS.out_of_scope} value={count("out_of_scope")} />
      <Tile
        label="Người rà đã kết luận"
        value={
          counts ? (
            `${num(counts.reviewed_on_review_list)} / ${num(counts.review_list)}`
          ) : sheet.isError ? (
            "—"
          ) : (
            <Skeleton className="h-7 w-16" />
          )
        }
        hint={
          counts && counts.review_list > 0 ? (
            <span
              aria-hidden
              className="block h-1.5 overflow-hidden rounded-full bg-muted"
            >
              <span
                className="block h-full rounded-full bg-primary"
                style={{
                  width: `${Math.round((counts.reviewed_on_review_list / counts.review_list) * 100)}%`,
                }}
              />
            </span>
          ) : undefined
        }
      />
    </div>
  );
}
