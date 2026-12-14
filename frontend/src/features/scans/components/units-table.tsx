import { PaginationBar } from "@/components/common/pagination-bar";
import { QueryError } from "@/components/common/query-error";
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
import { useReviewSheet } from "@/features/scans/api/get-review-sheet";
import { useUnits } from "@/features/scans/api/get-units";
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

/** Display names of the screening-step tools that reported this unit, or "". */
function screeningTools(unit: Unit) {
  return Object.entries(SCREENING_TOOLS)
    .filter(([tool]) => unit.tools.includes(tool))
    .map(([, label]) => label)
    .join(", ");
}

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
  if (query.isPending) return <p role="status">Đang tải đơn vị…</p>;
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
    <div className="space-y-4">
      {order === "placement" && data.items.length > 0 && (
        <p className="text-sm text-muted-foreground">
          Thứ tự mặc định: danh sách rà chính trước, rồi danh sách tham khảo,
          rồi các mục còn lại; trong mỗi danh sách xếp theo mức ưu tiên. Đây chỉ
          là thứ tự hiển thị.
        </p>
      )}
      {data.items.length === 0 ? (
        <p className="rounded-md border border-dashed p-6 text-muted-foreground">
          Không có đơn vị phù hợp bộ lọc. Kết quả này không chứng minh mã nguồn
          an toàn.
        </p>
      ) : (
        <Table aria-label="Đơn vị">
          <TableHeader>
            <TableRow>
              {[
                ...(ranked ? ["Lý do ưu tiên"] : []),
                "Mức",
                "Nhóm",
                "file:dòng",
                "Hàm sink",
                "Vai trò đối số",
                "Sàng lọc",
                "CodeQL",
                "Thẩm định",
                "Bằng chứng",
                "decision_id",
                "Lý do",
                VERDICT_COLUMN,
              ].map((heading) => (
                <TableHead key={heading}>{heading}</TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {data.items.map((unit) => (
              <TableRow
                key={unit.id}
                className="cursor-pointer"
                onClick={() => onSelect(unit.id)}
              >
                {ranked && (
                  <TableCell className="max-w-72 whitespace-normal">
                    {unit.review_order ? (
                      <span
                        title={`Vị trí theo bằng chứng ${unit.review_order.position}, theo hàng đợi ${unit.review_order.queue_position}`}
                      >
                        <Badge variant="secondary" className="mr-1">
                          #{unit.review_order.position}
                        </Badge>
                        {unit.review_order.reason}
                      </span>
                    ) : (
                      "—"
                    )}
                  </TableCell>
                )}
                <TableCell>
                  <Badge variant="outline">{unit.priority}</Badge>
                </TableCell>
                <TableCell>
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
                <TableCell>
                  <Button
                    variant="link"
                    className="h-auto max-w-80 justify-start p-0 text-left whitespace-normal"
                    aria-label={`Xem đơn vị ${unit.path ?? unit.unit_key}:${unit.start_line ?? "—"}`}
                    onClick={(event) => {
                      event.stopPropagation();
                      onSelect(unit.id);
                    }}
                  >
                    {unit.path ?? "Không rõ file"}:{unit.start_line ?? "—"}
                  </Button>
                </TableCell>
                <TableCell>{unit.sink_kind ?? "Chưa xác định"}</TableCell>
                <TableCell>{unit.argument_role ?? "Chưa xác định"}</TableCell>
                <TableCell>
                  <span
                    aria-label={
                      screeningTools(unit)
                        ? `Có cảnh báo sàng lọc: ${screeningTools(unit)}`
                        : "Không có cảnh báo sàng lọc"
                    }
                  >
                    {screeningTools(unit) || "✗"}
                  </span>
                </TableCell>
                <TableCell>
                  <span
                    aria-label={
                      unit.tools.includes("codeql")
                        ? "Có cảnh báo CodeQL"
                        : "Không có cảnh báo CodeQL"
                    }
                  >
                    {unit.tools.includes("codeql") ? "✓" : "✗"}
                  </span>
                </TableCell>
                <TableCell className="max-w-56 whitespace-normal">
                  {unit.disposition === "filtered"
                    ? `${DISPOSITIONS.filtered}: ${FILTER_RULES[unit.filter_rule ?? ""] ?? unit.filter_rule ?? "có bằng chứng"}`
                    : unit.review_list?.list === "reference"
                      ? REVIEW_LISTS.reference
                      : DISPOSITIONS[unit.disposition]}
                </TableCell>
                <TableCell className="max-w-56 whitespace-normal">
                  {EVIDENCE_STATES[unit.evidence_state]}
                </TableCell>
                <TableCell>{unit.decision_id}</TableCell>
                <TableCell className="max-w-80 truncate" title={unit.reason}>
                  {unit.reason}
                </TableCell>
                <TableCell>
                  {verdicts ? (
                    <VerdictBadge verdict={verdicts.get(unit.id)} />
                  ) : (
                    <span title="Phiếu thẩm định chưa tải được">—</span>
                  )}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      <PaginationBar
        page={page}
        pageSize={data.limit}
        total={data.total}
        disabled={query.isFetching}
        onPageChange={onPageChange}
      />
    </div>
  );
}
