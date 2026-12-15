import { DownloadIcon } from "lucide-react";
import type { ReactNode } from "react";
import { QueryError } from "@/components/common/query-error";
import { SectionCard } from "@/components/common/section-card";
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
import { getSarifUrl, useReport } from "@/features/scans/api/get-report";
import {
  EVIDENCE_STATES,
  FAMILIES,
  FILTER_RULES,
  type EvidenceState,
  type ScanReport,
} from "@/features/scans/types";
import { cn } from "@/lib/utils";

// `whenPresent` rows describe an exception; they are shown only when the count is not zero.
const STAGES: {
  key: keyof ScanReport["stages"];
  label: string;
  whenPresent?: boolean;
}[] = [
  { key: "detection_alerts", label: "Cảnh báo của các công cụ phát hiện" },
  {
    key: "evidence_results",
    label:
      "Kết quả của truy vấn bằng chứng lưu kèm đơn vị (không phải cảnh báo riêng)",
    whenPresent: true,
  },
  {
    key: "unranked_alerts",
    label:
      "Cảnh báo chưa xếp hạng vì lượt chạy dở: không có trong danh sách rà, có trong SARIF",
    whenPresent: true,
  },
  { key: "units", label: "Đơn vị sau khi gộp theo lời gọi và vai trò đối số" },
  { key: "candidates", label: "Ứng viên rà soát (mỗi lời gọi một mục)" },
  { key: "main_list", label: "Danh sách rà chính sau khi lọc" },
  {
    key: "reference",
    label:
      "Danh sách tham khảo: còn thuộc diện rà nhưng không nằm trong danh sách rà chính",
    whenPresent: true,
  },
  { key: "filtered", label: "Đã lọc vì thỏa điều kiện lọc của nhóm" },
  {
    key: "out_of_scope",
    label:
      "Ngoài phạm vi rà đã khai báo (mã kiểm thử): không vào danh sách rà, có trong SARIF",
    whenPresent: true,
  },
  {
    key: "demoted",
    label: "Chỉ hạ ưu tiên (P3/P4), vẫn trong danh sách rà chính",
  },
];

// Steps that run no analysis of their own (the shared CodeQL database, the sink locator) show only
// when incomplete; every other step of a family is listed as what ran.
const QUIET_STEPS = new Set(["shared", "locator"]);

const STEP_STATES: Record<string, string> = {
  partial: "dở",
  failed: "lỗi",
};

type ReportStep = {
  name: string;
  kind: string | null;
  status: string | null;
};

// What ran for one family and language: its tool passes, plus any data step that did not complete
// (a partial or failed step means part of the family's data is missing).
function ranSteps(steps: ReportStep[] | undefined): string {
  const shown = (steps ?? []).filter(
    (step) => !QUIET_STEPS.has(step.kind ?? "") || step.status !== "completed",
  );
  if (!shown.length) return "";
  const names = shown.map((step) =>
    step.status && step.status !== "completed"
      ? `${step.name} (${STEP_STATES[step.status] ?? step.status})`
      : step.name,
  );
  return ` · đã chạy: ${names.join(", ")}`;
}

/** A column of a count table: numbers align right, long text wraps within a width. */
type Column = { heading: string; numeric?: boolean; className?: string };

function Counts({
  label,
  columns,
  rows,
  title,
  description,
  dense = false,
}: {
  label: string;
  columns: Column[];
  rows: (string | number)[][];
  title?: string;
  description?: ReactNode;
  /** Many short rows (one per step): tighter rows keep the table scannable. */
  dense?: boolean;
}) {
  const edge = (index: number) =>
    cn(index === 0 && "pl-4", index === columns.length - 1 && "pr-4");
  return (
    <div className="min-w-0 space-y-2.5">
      <div className="space-y-0.5">
        <h3 className="text-sm font-semibold">{title ?? label}</h3>
        {description && (
          <p className="text-xs leading-relaxed text-muted-foreground">
            {description}
          </p>
        )}
      </div>
      <TableFrame className={cn("shadow-none", dense && "[&_td]:py-1.5")}>
        <Table aria-label={label}>
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              {columns.map((column, index) => (
                <TableHead
                  key={column.heading}
                  className={cn(
                    "whitespace-normal",
                    column.numeric && "min-w-16 text-right",
                    edge(index),
                  )}
                >
                  {column.heading}
                </TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((row) => (
              <TableRow key={String(row[0])} className="align-top">
                {row.map((cell, index) => (
                  <TableCell
                    key={index}
                    className={cn(
                      "whitespace-normal",
                      columns[index]?.numeric && "text-right tabular-nums",
                      columns[index]?.className,
                      edge(index),
                    )}
                  >
                    {cell}
                  </TableCell>
                ))}
              </TableRow>
            ))}
            {rows.length === 0 && (
              <TableRow className="hover:bg-transparent">
                <TableCell
                  colSpan={columns.length}
                  className="px-4 text-muted-foreground"
                >
                  Không có dữ liệu
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </TableFrame>
    </div>
  );
}

const NUMERIC = { numeric: true } as const;

function ReportBody({ report }: { report: ScanReport }) {
  const steps = Object.entries(report.steps).flatMap(([language, entries]) =>
    Object.entries(entries)
      // Version checks take a fraction of a second and say nothing about the scan.
      .filter(([step]) => !step.endsWith("-version"))
      .map(([step, record]) => [
        `${language} · ${step}`,
        String(record.status ?? "—"),
        typeof record.seconds === "number" ? record.seconds.toFixed(1) : "—",
        typeof record.raw_findings === "number" ? record.raw_findings : "—",
      ]),
  );
  // Files a family's declared review scope leaves out: their alerts are kept and exported, not reviewed.
  const outsideFiles = report.families.flatMap((family) =>
    (family.out_of_scope_files ?? []).map((file) => [
      FAMILIES[family.family],
      file.path,
      file.language ?? "—",
      `${file.reason} (${file.scope})`,
      file.candidates,
      file.raw_alerts,
      file.tools.join(", "),
    ]),
  );
  return (
    <div className="space-y-8">
      <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <Counts
          label="Các bước của quy trình"
          columns={[{ heading: "Bước" }, { heading: "Số lượng", ...NUMERIC }]}
          rows={STAGES.filter(
            ({ key, whenPresent }) => !whenPresent || report.stages[key] > 0,
          ).map(({ key, label }) => [label, report.stages[key]])}
        />
        <div className="space-y-6">
          <Counts
            label="Đóng góp của từng công cụ"
            columns={[
              { heading: "Công cụ", className: "font-mono text-xs" },
              { heading: "Ứng viên có báo", ...NUMERIC },
              { heading: "Chỉ công cụ này báo", ...NUMERIC },
            ]}
            rows={Object.entries(report.sources).map(([tool, counts]) => [
              tool,
              counts.candidates,
              counts.only,
            ])}
          />
          <Counts
            label="Ứng viên đã lọc theo quy tắc"
            columns={[
              { heading: "Quy tắc lọc" },
              { heading: "Số ứng viên", ...NUMERIC },
            ]}
            rows={Object.entries(report.filtered_by_rule).map(
              ([rule, count]) => [FILTER_RULES[rule] ?? rule, count],
            )}
          />
        </div>
      </div>
      <Counts
        label="Trước–sau theo nhóm phân tích"
        columns={[
          { heading: "Nhóm", className: "min-w-36 font-medium" },
          { heading: "Cảnh báo phát hiện", ...NUMERIC },
          { heading: "Đơn vị", ...NUMERIC },
          { heading: "Ứng viên", ...NUMERIC },
          { heading: "Danh sách rà chính", ...NUMERIC },
          { heading: "Đã lọc", ...NUMERIC },
          { heading: "Trạng thái bằng chứng", className: "min-w-36 text-xs" },
          {
            heading: "Theo ngôn ngữ",
            className: "min-w-72 text-xs text-muted-foreground",
          },
        ]}
        rows={report.families.map((family) => [
          FAMILIES[family.family],
          family.evidence_results > 0
            ? `${family.detection_alerts} (và ${family.evidence_results} kết quả truy vấn bằng chứng)`
            : family.detection_alerts,
          family.units,
          family.candidates,
          family.main_list,
          family.filtered,
          Object.entries(family.evidence_states)
            .map(
              ([state, count]) =>
                `${EVIDENCE_STATES[state as EvidenceState]}: ${count}`,
            )
            .join("; ") || "—",
          family.languages
            .map(
              (row) =>
                `${row.language} (${row.profile_id ?? "—"}${row.status ? `, ${row.status}` : ""}): ${row.candidates} ứng viên, ${row.main_list} rà chính${row.reference ? `, ${row.reference} tham khảo` : ""}, ${row.filtered} đã lọc${row.out_of_scope ? `, ${row.out_of_scope} ngoài phạm vi rà` : ""}${ranSteps(row.steps)}`,
            )
            .join("; ") || "—",
        ])}
      />
      {outsideFiles.length > 0 && (
        <Counts
          label="Tệp ngoài phạm vi rà"
          columns={[
            { heading: "Nhóm" },
            { heading: "Tệp", className: "font-mono text-xs wrap-anywhere" },
            { heading: "Ngôn ngữ" },
            { heading: "Lý do" },
            { heading: "Mục", ...NUMERIC },
            { heading: "Cảnh báo", ...NUMERIC },
            { heading: "Công cụ" },
          ]}
          rows={outsideFiles}
        />
      )}
      <Counts
        label="Thời gian từng bước"
        dense
        columns={[
          { heading: "Ngôn ngữ · bước", className: "font-mono text-xs" },
          { heading: "Trạng thái" },
          { heading: "Giây", ...NUMERIC },
          { heading: "Cảnh báo", ...NUMERIC },
        ]}
        rows={steps}
      />
    </div>
  );
}

export function ScanReportPanel({
  scanId,
  id,
}: {
  scanId: string;
  id?: string;
}) {
  const query = useReport({ scanId });
  const report = query.data;
  return (
    <SectionCard
      id={id}
      className="scroll-mt-28"
      aria-label="Báo cáo trước–sau"
      title="Báo cáo trước–sau"
      description="Lọc chỉ chuyển ứng viên ra khỏi danh sách rà chính khi một công cụ cung cấp bằng chứng cụ thể. Ứng viên đã lọc vẫn được giữ cùng cảnh báo gốc và lý do."
      action={
        report && (
          <>
            <Button asChild variant="outline" size="sm">
              <a
                href={`data:application/json;charset=utf-8,${encodeURIComponent(JSON.stringify(report, null, 2))}`}
                download={`scan-report-${report.scan_id}.json`}
              >
                <DownloadIcon data-icon="inline-start" />
                Tải báo cáo JSON
              </a>
            </Button>
            <Button asChild variant="outline" size="sm">
              <a
                href={getSarifUrl(scanId)}
                download={`scan-${report.scan_id}.sarif`}
              >
                <DownloadIcon data-icon="inline-start" />
                Tải SARIF hợp nhất
              </a>
            </Button>
          </>
        )
      }
    >
      {query.isPending ? (
        <div className="space-y-3">
          <p role="status" className="text-sm text-muted-foreground">
            Đang tải báo cáo…
          </p>
          <Skeleton className="h-32 w-full" />
        </div>
      ) : query.isError ? (
        <QueryError
          error={query.error}
          onRetry={() => void query.refetch()}
          retrying={query.isFetching}
        />
      ) : (
        <ReportBody report={query.data} />
      )}
    </SectionCard>
  );
}
