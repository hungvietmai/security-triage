import { QueryError } from "@/components/common/query-error";
import { Button } from "@/components/ui/button";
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
  { key: "main_list", label: "Danh sách rà chính sau khi gạn" },
  {
    key: "reference",
    label:
      "Danh sách tham khảo: còn thuộc diện rà nhưng không nằm trong danh sách rà chính",
    whenPresent: true,
  },
  { key: "filtered", label: "Đã gạn vì thỏa điều kiện gạn của nhóm" },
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

function Counts({
  label,
  head,
  rows,
}: {
  label: string;
  head: string[];
  rows: (string | number)[][];
}) {
  return (
    <Table aria-label={label}>
      <TableHeader>
        <TableRow>
          {head.map((heading) => (
            <TableHead key={heading}>{heading}</TableHead>
          ))}
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((row) => (
          <TableRow key={String(row[0])}>
            {row.map((cell, index) => (
              <TableCell key={index} className="whitespace-normal">
                {cell}
              </TableCell>
            ))}
          </TableRow>
        ))}
        {rows.length === 0 && (
          <TableRow>
            <TableCell colSpan={head.length}>Không có dữ liệu</TableCell>
          </TableRow>
        )}
      </TableBody>
    </Table>
  );
}

export function ScanReportPanel({ scanId }: { scanId: string }) {
  const query = useReport({ scanId });
  if (query.isPending) return <p role="status">Đang tải báo cáo…</p>;
  if (query.isError)
    return (
      <QueryError
        error={query.error}
        onRetry={() => void query.refetch()}
        retrying={query.isFetching}
      />
    );
  const report = query.data;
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
    <section className="space-y-4" aria-label="Báo cáo trước–sau">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-lg font-semibold">Báo cáo trước–sau</h2>
        <div className="flex flex-wrap gap-2">
          <Button asChild variant="outline">
            <a
              href={`data:application/json;charset=utf-8,${encodeURIComponent(JSON.stringify(report, null, 2))}`}
              download={`scan-report-${report.scan_id}.json`}
            >
              Tải báo cáo JSON
            </a>
          </Button>
          <Button asChild variant="outline">
            <a
              href={getSarifUrl(scanId)}
              download={`scan-${report.scan_id}.sarif`}
            >
              Tải SARIF hợp nhất
            </a>
          </Button>
        </div>
      </div>
      <p className="text-sm text-muted-foreground">
        Gạn chỉ chuyển ứng viên ra khỏi danh sách rà chính khi một công cụ cung
        cấp bằng chứng cụ thể. Ứng viên đã gạn vẫn được giữ cùng cảnh báo gốc và
        lý do.
      </p>
      <Counts
        label="Các bước của quy trình"
        head={["Bước", "Số lượng"]}
        rows={STAGES.filter(
          ({ key, whenPresent }) => !whenPresent || report.stages[key] > 0,
        ).map(({ key, label }) => [label, report.stages[key]])}
      />
      <Counts
        label="Trước–sau theo nhóm phân tích"
        head={[
          "Nhóm",
          "Cảnh báo phát hiện",
          "Đơn vị",
          "Ứng viên",
          "Danh sách rà chính",
          "Đã gạn",
          "Trạng thái bằng chứng",
          "Theo ngôn ngữ",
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
                `${row.language} (${row.profile_id ?? "—"}${row.status ? `, ${row.status}` : ""}): ${row.candidates} ứng viên, ${row.main_list} rà chính${row.reference ? `, ${row.reference} tham khảo` : ""}, ${row.filtered} đã gạn${row.out_of_scope ? `, ${row.out_of_scope} ngoài phạm vi rà` : ""}${ranSteps(row.steps)}`,
            )
            .join("; ") || "—",
        ])}
      />
      {outsideFiles.length > 0 && (
        <Counts
          label="Tệp ngoài phạm vi rà"
          head={[
            "Nhóm",
            "Tệp",
            "Ngôn ngữ",
            "Lý do",
            "Mục",
            "Cảnh báo",
            "Công cụ",
          ]}
          rows={outsideFiles}
        />
      )}
      <Counts
        label="Đóng góp của từng công cụ"
        head={["Công cụ", "Ứng viên có báo", "Chỉ công cụ này báo"]}
        rows={Object.entries(report.sources).map(([tool, counts]) => [
          tool,
          counts.candidates,
          counts.only,
        ])}
      />
      <Counts
        label="Ứng viên đã gạn theo quy tắc"
        head={["Quy tắc gạn", "Số ứng viên"]}
        rows={Object.entries(report.filtered_by_rule).map(([rule, count]) => [
          FILTER_RULES[rule] ?? rule,
          count,
        ])}
      />
      <Counts
        label="Thời gian từng bước"
        head={["Ngôn ngữ · bước", "Trạng thái", "Giây", "Cảnh báo"]}
        rows={steps}
      />
    </section>
  );
}
