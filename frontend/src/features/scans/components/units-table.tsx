import { PaginationBar } from "@/components/common/pagination-bar";
import { QueryError } from "@/components/common/query-error";
import { TableFrame } from "@/components/common/table-frame";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useReviewSheet } from "@/features/scans/api/get-review-sheet";
import { useUnits } from "@/features/scans/api/get-units";
import { BreakableText } from "@/features/scans/components/breakable-text";
import { TierBadge } from "@/features/scans/components/tier-badge";
import { VerdictBadge } from "@/features/scans/components/verdict-badge";
import {
  DISPOSITIONS,
  EVIDENCE_STATES,
  FAMILIES,
  FILTER_RULES,
  REVIEW_LISTS,
  SCREENING_TOOLS,
  UNITS_PAGE_SIZE,
  VERDICT_COLUMN,
  type Disposition,
  type Family,
  type ReviewList,
  type UnitsOrder,
  type Tier,
  type Tool,
  type Unit,
} from "@/features/scans/types";
import { cn } from "@/lib/utils";

/** Display names of the screening-step tools that reported this unit, or "". */
function screeningTools(unit: Unit) {
  return Object.entries(SCREENING_TOOLS)
    .filter(([tool]) => unit.tools.includes(tool))
    .map(([, label]) => label)
    .join(", ");
}

// The reviewer's verdict stays in view at the right edge (from md up) while the analysis columns
// scroll beneath it: a separate fact, drawn apart. Sticky cells need an opaque background, mixed
// to match the tinted header and the row hover.
const STICKY =
  "md:sticky md:right-0 md:z-[1] md:shadow-[inset_1px_0_0_var(--border)]";
const STICKY_HEAD = "md:bg-[color-mix(in_oklch,var(--muted)_60%,var(--card))]";
const STICKY_CELL =
  "md:bg-card md:group-hover:bg-[color-mix(in_oklch,var(--muted)_50%,var(--card))]";

// Column widths: headings and code-like values wrap at name boundaries; the location and the reasons
// keep a minimum width. Below 1536 px the sink, the argument role and decision_id (all three also in
// the unit sheet) are hidden, so a row stays short; they stay in the DOM.
const WIDE_ONLY = "hidden 2xl:table-cell";
const HEADINGS: { label: string; className?: string }[] = [
  { label: "Mức", className: "w-14" },
  { label: "Nhóm" },
  { label: "file:dòng", className: "min-w-40" },
  { label: "Hàm sink", className: cn("min-w-24", WIDE_ONLY) },
  { label: "Vai trò đối số", className: cn("min-w-20", WIDE_ONLY) },
  { label: "Sàng lọc" },
  { label: "CodeQL", className: "text-center" },
  { label: "Thẩm định", className: "min-w-22" },
  { label: "Bằng chứng", className: "min-w-22" },
  { label: "decision_id", className: WIDE_ONLY },
  { label: "Lý do", className: "min-w-32" },
  { label: VERDICT_COLUMN, className: cn("min-w-28", STICKY, STICKY_HEAD) },
];

export function UnitsTable({
  scanId,
  page,
  tier,
  tool,
  list,
  reviewList,
  family,
  order,
  onPageChange,
  onSelect,
}: {
  scanId: string;
  page: number;
  tier?: Tier;
  tool?: Tool;
  list?: Disposition;
  reviewList?: ReviewList;
  family?: Family;
  order?: UnitsOrder;
  onPageChange: (page: number) => void;
  onSelect: (unitId: string) => void;
}) {
  const query = useUnits({
    scanId,
    params: {
      limit: UNITS_PAGE_SIZE,
      offset: (page - 1) * UNITS_PAGE_SIZE,
      tier,
      tool,
      // The main list is the units on the review list, so it excludes the reference units.
      disposition: list === "review" ? undefined : list,
      review_list: list === "review" ? "review" : reviewList,
      family,
      order,
    },
  });
  // The reviewer's verdicts: one request per scan page (shared with the review card), merged by
  // unit ID. Until it answers no row claims "not reviewed".
  const sheet = useReviewSheet({ scanId });
  const verdicts = sheet.data
    ? new Map(sheet.data.items.map((item) => [item.unit_id, item.verdict]))
    : null;
  if (query.isPending)
    return (
      <TableFrame>
        <div className="space-y-3 p-4">
          <p role="status" className="text-sm text-muted-foreground">
            Đang tải đơn vị…
          </p>
          <Skeleton className="h-9 w-full" />
          <Skeleton className="h-9 w-full" />
          <Skeleton className="h-9 w-2/3" />
        </div>
      </TableFrame>
    );
  if (query.isError)
    return (
      <QueryError
        error={query.error}
        onRetry={() => void query.refetch()}
        retrying={query.isFetching}
      />
    );
  const data = query.data;
  // The server ranks the list by evidence (experimental) and says why for each unit.
  const ranked = data.items.some((unit) => unit.review_order);
  return (
    <div className="space-y-3">
      {order === "placement" && data.items.length > 0 && (
        <p className="text-xs leading-relaxed text-muted-foreground">
          Thứ tự mặc định: danh sách rà chính trước, rồi danh sách tham khảo,
          rồi các mục còn lại; trong mỗi danh sách xếp theo mức ưu tiên. Đây chỉ
          là thứ tự hiển thị.
        </p>
      )}
      <TableFrame
        footer={
          <PaginationBar
            page={page}
            pageSize={data.limit}
            total={data.total}
            disabled={query.isFetching}
            onPageChange={onPageChange}
          />
        }
      >
        {data.items.length === 0 ? (
          <p className="m-4 rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
            Không có đơn vị phù hợp bộ lọc. Kết quả này không chứng minh mã
            nguồn an toàn.
          </p>
        ) : (
          <Table aria-label="Đơn vị">
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                {ranked && (
                  <TableHead className="min-w-56 pl-4">Lý do ưu tiên</TableHead>
                )}
                {HEADINGS.map(({ label, className }, index) => (
                  <TableHead
                    key={label}
                    className={cn(
                      "whitespace-normal",
                      className,
                      index === 0 && !ranked && "pl-4",
                      index === HEADINGS.length - 1 && "pr-4",
                    )}
                  >
                    {label}
                  </TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.items.map((unit) => {
                const tools = screeningTools(unit);
                const codeql = unit.tools.includes("codeql");
                return (
                  <TableRow
                    key={unit.id}
                    className="group cursor-pointer"
                    onClick={() => onSelect(unit.id)}
                  >
                    {ranked && (
                      <TableCell className="max-w-72 pl-4 text-xs whitespace-normal">
                        {unit.review_order ? (
                          <span
                            title={`Vị trí theo bằng chứng ${unit.review_order.position}, theo hàng đợi ${unit.review_order.queue_position}`}
                          >
                            <span className="mr-1.5 inline-flex h-5 items-center rounded bg-muted px-1.5 font-mono font-medium tabular-nums">
                              #{unit.review_order.position}
                            </span>
                            {unit.review_order.reason}
                          </span>
                        ) : (
                          "—"
                        )}
                      </TableCell>
                    )}
                    <TableCell className={cn(!ranked && "pl-4")}>
                      <TierBadge tier={unit.priority} />
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      <span
                        title={
                          unit.analysis_family
                            ? FAMILIES[unit.analysis_family]
                            : "Chưa ghi nhận nhóm"
                        }
                      >
                        {unit.cwe ??
                          (unit.analysis_family
                            ? FAMILIES[unit.analysis_family]
                            : "—")}
                      </span>
                    </TableCell>
                    <TableCell className="max-w-64 whitespace-normal">
                      <Button
                        variant="link"
                        className="h-auto justify-start p-0 text-left font-mono text-[13px] leading-snug font-normal break-words whitespace-normal"
                        data-unit-id={unit.id}
                        aria-label={`Xem đơn vị ${unit.path ?? unit.unit_key}:${unit.start_line ?? "—"}`}
                        onClick={(event) => {
                          event.stopPropagation();
                          onSelect(unit.id);
                        }}
                      >
                        <BreakableText
                          text={`${unit.path ?? "Không rõ file"}:${unit.start_line ?? "—"}`}
                        />
                      </Button>
                    </TableCell>
                    <TableCell
                      className={cn(
                        "max-w-44 text-xs break-words whitespace-normal",
                        WIDE_ONLY,
                      )}
                    >
                      {unit.sink_kind ? (
                        <code>
                          <BreakableText text={unit.sink_kind} />
                        </code>
                      ) : (
                        <span className="text-muted-foreground">
                          Chưa xác định
                        </span>
                      )}
                    </TableCell>
                    <TableCell
                      className={cn(
                        "max-w-36 text-xs break-words whitespace-normal",
                        WIDE_ONLY,
                      )}
                    >
                      {unit.argument_role ? (
                        <code>
                          <BreakableText text={unit.argument_role} />
                        </code>
                      ) : (
                        <span className="text-muted-foreground">
                          Chưa xác định
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="text-xs whitespace-normal">
                      <span
                        role="img"
                        aria-label={
                          tools
                            ? `Có cảnh báo sàng lọc: ${tools}`
                            : "Không có cảnh báo sàng lọc"
                        }
                        className={cn(!tools && "text-muted-foreground")}
                      >
                        {tools || "✗"}
                      </span>
                    </TableCell>
                    <TableCell className="text-center">
                      <span
                        role="img"
                        aria-label={
                          codeql
                            ? "Có cảnh báo CodeQL"
                            : "Không có cảnh báo CodeQL"
                        }
                        className={cn(
                          "font-medium",
                          !codeql && "text-muted-foreground",
                        )}
                      >
                        {codeql ? "✓" : "✗"}
                      </span>
                    </TableCell>
                    <TableCell className="max-w-40 text-xs whitespace-normal">
                      {unit.disposition === "filtered"
                        ? `${DISPOSITIONS.filtered}: ${FILTER_RULES[unit.filter_rule ?? ""] ?? unit.filter_rule ?? "có bằng chứng"}`
                        : unit.review_list?.list === "reference"
                          ? REVIEW_LISTS.reference
                          : DISPOSITIONS[unit.disposition]}
                    </TableCell>
                    <TableCell className="max-w-40 text-xs whitespace-normal text-muted-foreground">
                      {EVIDENCE_STATES[unit.evidence_state]}
                    </TableCell>
                    <TableCell
                      className={cn(
                        "font-mono text-xs break-words whitespace-normal",
                        WIDE_ONLY,
                      )}
                    >
                      <BreakableText text={unit.decision_id} />
                    </TableCell>
                    <TableCell
                      className="max-w-56 text-xs wrap-anywhere whitespace-normal text-muted-foreground"
                      title={unit.reason}
                    >
                      <span className="line-clamp-3">{unit.reason}</span>
                    </TableCell>
                    <TableCell className={cn("pr-4", STICKY, STICKY_CELL)}>
                      {verdicts ? (
                        <VerdictBadge verdict={verdicts.get(unit.id)} />
                      ) : (
                        <span title="Phiếu thẩm định chưa tải được">—</span>
                      )}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
      </TableFrame>
    </div>
  );
}
